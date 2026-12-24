"""Transforma os dados do AD (snapshot do ADShield + relações) no grafo de ataque."""

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .grafo import Aresta, Grafo
from .relacoes import ACL_POR_ALVO, TIPOS

AUTENTICADOS = "grupo:usuários autenticados"
TIPOS_DE_NO = ("usuario", "grupo", "computador", "dominio")


class ErroDeDados(ValueError):
    """Arquivo de entrada com formato inesperado."""


@dataclass
class Ambiente:
    dominio: str
    grafo: Grafo = field(default_factory=Grafo)
    nomes: dict[str, str] = field(default_factory=dict)
    usuarios: set[str] = field(default_factory=set)      # contas habilitadas
    administradores: set[str] = field(default_factory=set)  # privilegiados por função
    avisos: list[str] = field(default_factory=list)

    @property
    def alvo(self) -> str:
        return "dominio:" + self.dominio.lower()

    @property
    def origens(self) -> set[str]:
        """Contas comuns: qualquer uma delas pode ser a primeira a cair num phishing."""
        return self.usuarios - self.administradores

    def nome(self, no: str) -> str:
        return self.nomes.get(no, no.split(":", 1)[-1])


def ler_json(caminho: str | Path) -> dict:
    try:
        # utf-8-sig: o PowerShell 5.1 grava BOM
        dados = json.loads(Path(caminho).read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as erro:
        raise ErroDeDados(f"{caminho}: JSON inválido na linha {erro.lineno}") from erro
    if not isinstance(dados, dict):
        raise ErroDeDados(f"{caminho}: esperado um objeto JSON")
    return dados


def _lista(dados: dict, chave: str) -> list:
    valor = dados.get(chave)
    if valor is None:
        return []
    # ConvertTo-Json transforma lista de um item só em objeto solto
    return valor if isinstance(valor, list) else [valor]


def _dias(data: str | None, referencia: str | None) -> int | None:
    try:
        inicio, fim = (datetime.fromisoformat(str(d).replace("Z", "+00:00")) for d in (data, referencia))
        return (fim - inicio).days
    except (ValueError, TypeError):
        return None


def montar(snapshot: dict | None, relacoes: dict | None, custos: dict[str, int] | None = None) -> Ambiente:
    snapshot, relacoes, custos = snapshot or {}, relacoes or {}, custos or {}
    if desconhecidos := set(custos) - {t for t, r in TIPOS.items() if r.custo is not None}:
        raise ErroDeDados(f"custos: tipo desconhecido ou não ajustável: {', '.join(sorted(desconhecidos))}")
    if any(not isinstance(c, int) or c < 1 for c in custos.values()):
        raise ErroDeDados("custos: use inteiros a partir de 1")
    meta = snapshot.get("Meta") or relacoes.get("Meta") or {}
    if not meta.get("Domain"):
        raise ErroDeDados("faltou Meta.Domain: o arquivo é um snapshot do ADShield ou um relacoes.json?")

    amb = Ambiente(dominio=meta["Domain"])
    amb.nomes[amb.alvo] = amb.dominio
    amb.grafo.no(amb.alvo)
    amb.nomes[AUTENTICADOS] = "Usuários autenticados"
    desabilitados: set[str] = set()
    controladores: set[str] = set()

    def no(tipo: str, nome: str) -> str:
        ident = f"{tipo}:{nome.lower()}"
        amb.nomes.setdefault(ident, nome)
        amb.grafo.no(ident)
        return ident

    def ligar(origem: str, destino: str, tipo: str, esforco: int | None = None) -> None:
        if origem in desabilitados or destino in desabilitados:
            return
        r = TIPOS[tipo]
        amb.grafo.ligar(Aresta(origem, destino, tipo, esforco or r.esforco,
                               None if r.custo is None else custos.get(tipo, r.custo)))

    def referencia(texto: str) -> str:
        tipo, _, nome = str(texto).partition(":")
        tipo = tipo.lower()
        if tipo == "dominio":
            return amb.alvo
        if tipo not in TIPOS_DE_NO or not nome:
            raise ErroDeDados(f"referência inválida: {texto!r} (use usuario:, grupo:, computador: ou dominio)")
        ident = no(tipo, nome)
        if tipo == "usuario" and ident not in amb.usuarios and ident not in desabilitados:
            amb.usuarios.add(ident)
            if conhecidos:
                amb.avisos.append(f"{nome} aparece nas relações mas não no snapshot; tratado como habilitado")
        return ident

    # 1. Contas e computadores
    conhecidos = bool(snapshot.get("Users"))
    contas = {}
    for u in _lista(snapshot, "Users"):
        ident = no("usuario", u["SamAccountName"])
        contas[ident] = u
        (amb.usuarios if u.get("Enabled", True) else desabilitados).add(ident)
    for c in _lista(snapshot, "Computers"):
        ident = no("computador", c["Name"])
        if not c.get("Enabled", True):
            desabilitados.add(ident)
        elif c.get("IsDomainController"):
            controladores.add(ident)
            ligar(ident, amb.alvo, "ControlaDominio")
        elif c.get("TrustedForDelegation"):
            ligar(ident, amb.alvo, "DelegacaoIrrestrita")

    # 2. Grupos. Só o membro DIRETO de grupo privilegiado é "administrador por função":
    #    grupo aninhado dentro de Domain Admins é justamente um dos problemas a achar.
    grupos_lidos = set()
    for g in _lista(relacoes, "Grupos"):
        grupo = no("grupo", g["Nome"])
        grupos_lidos.add(grupo)
        if g.get("Privilegiado"):
            ligar(grupo, amb.alvo, "ControlaDominio")
        for m in _lista(g, "Membros"):
            membro = referencia(m)
            if g.get("Privilegiado") and membro.startswith("usuario:"):
                amb.administradores.add(membro)
                ligar(membro, grupo, "AdminPorFuncao")
            else:
                ligar(membro, grupo, "MembroDe")
    for nome, membros in (snapshot.get("PrivilegedGroups") or {}).items():
        grupo = no("grupo", nome)
        if grupo in grupos_lidos:
            continue
        ligar(grupo, amb.alvo, "ControlaDominio")
        for m in membros if isinstance(membros, list) else [membros] if membros else []:
            membro = referencia(f"usuario:{m}")
            amb.administradores.add(membro)
            ligar(membro, grupo, "AdminPorFuncao")

    # 3. Permissões, admins locais e sessões
    for acl in _lista(relacoes, "ACLs"):
        quem, alvo, direito = referencia(acl["Quem"]), referencia(acl["Alvo"]), acl["Direito"]
        if direito in ACL_POR_ALVO[alvo.split(":", 1)[0]]:
            ligar(quem, alvo, direito)
        else:
            amb.avisos.append(f"ignorado: {direito} não se aplica a {acl['Alvo']}")
    for a in _lista(relacoes, "AdminsLocais"):
        ligar(referencia(a["Quem"]), referencia("computador:" + a["Computador"]), "AdminLocal")
    for s in _lista(relacoes, "Sessoes"):
        maquina = referencia("computador:" + s["Computador"])
        if maquina not in controladores:  # quem controla o DC já controla o domínio
            ligar(maquina, referencia("usuario:" + s["Usuario"]), "Sessao")

    # 4. Kerberos: ataques que qualquer conta do domínio consegue iniciar
    coletado = meta.get("CollectedAt")
    for ident, u in contas.items():
        if ident in desabilitados:
            continue
        if _lista(u, "ServicePrincipalNames") and u["SamAccountName"].lower() != "krbtgt":
            idade = _dias(u.get("PasswordLastSet"), coletado)
            ligar(AUTENTICADOS, ident, "Kerberoast", 5 if idade is not None and idade < 365 else 3)
        if u.get("DoesNotRequirePreAuth"):
            ligar(AUTENTICADOS, ident, "ASREPRoast")
        if u.get("TrustedForDelegation"):
            ligar(ident, amb.alvo, "DelegacaoIrrestrita")
    for ident in sorted(amb.origens):
        ligar(ident, AUTENTICADOS, "ContaDoDominio")
    amb.avisos = list(dict.fromkeys(amb.avisos))
    return amb
