import copy
import csv
import itertools
import json
import random
import re

import pytest

from rotazero.analise import analisar
from rotazero.cli import main
from rotazero.demo import gerar
from rotazero.grafo import Aresta, Grafo
from rotazero.modelo import ErroDeDados, montar
from rotazero.relacoes import TIPOS
from rotazero.relatorio import gravar

META = {"Domain": "x.local", "CollectedAt": "2026-12-01T12:00:00Z"}


def usuario(nome, **extra):
    return {"SamAccountName": nome, "Enabled": True, **extra}


def ambiente(usuarios=("joao",), computadores=(), **relacoes):
    grupos = [{"Nome": "Domain Admins", "Privilegiado": True, "Membros": ["usuario:adm"]}]
    snap = {"Meta": META, "Users": [usuario("adm")] + [u if isinstance(u, dict) else usuario(u) for u in usuarios],
            "Computers": list(computadores)}
    return montar(snap, {"Meta": META, "Grupos": grupos + relacoes.pop("Grupos", []), **relacoes})


@pytest.fixture(scope="module")
def demo():
    return analisar(montar(*gerar()))


# --- algoritmo ---

def grafo_aleatorio(rnd):
    g = Grafo()
    nos = [str(i) for i in range(7)]
    for n in nos:
        g.no(n)
    for _ in range(12):
        o, d = rnd.sample(nos, 2)
        g.ligar(Aresta(o, d, f"t{rnd.random()}", rnd.randint(1, 3), rnd.choice([1, 1, 2, 3, None])))
    return g


@pytest.mark.parametrize("semente", range(150))
def test_corte_minimo_bate_com_forca_bruta(semente):
    """Compara com a resposta certa obtida testando TODAS as combinações possíveis."""
    g, origens, alvo = grafo_aleatorio(random.Random(semente)), {"0", "1"}, "6"
    removiveis = [i for i, a in enumerate(g.arestas) if a.custo is not None]
    melhor = None
    for n in range(len(removiveis) + 1):
        for combinacao in itertools.combinations(removiveis, n):
            if not origens & g.quem_alcanca(alvo, set(combinacao)):
                nota = (sum(g.arestas[i].custo for i in combinacao), n)
                melhor = nota if melhor is None else min(melhor, nota)
    corte = g.corte_minimo(origens, alvo)
    if melhor is None:
        assert corte is None
    else:
        assert not origens & g.quem_alcanca(alvo, set(corte))
        assert (sum(g.arestas[i].custo for i in corte), len(corte)) == melhor


def test_caminho_prefere_menor_esforco():
    g = Grafo()
    for o, d, e in (("a", "z", 9), ("a", "b", 2), ("b", "z", 2)):
        g.ligar(Aresta(o, d, "t", e, 1))
    assert [g.arestas[i].destino for i in g.caminho("a", "z", g.proximo_passo("z"))] == ["b", "z"]


# --- modelo ---

def test_dominio_limpo_nao_tem_rota():
    r = analisar(ambiente())
    assert (r.expostos, r.plano, r.sem_solucao) == (set(), [], False)


def test_admin_por_funcao_nao_conta_como_exposto():
    assert "usuario:adm" not in ambiente().origens


def test_sessao_de_admin_em_maquina_com_admin_local():
    r = analisar(ambiente(AdminsLocais=[{"Quem": "usuario:joao", "Computador": "PC"}],
                          Sessoes=[{"Usuario": "adm", "Computador": "PC"}]))
    assert r.expostos == {"usuario:joao"}
    assert len(r.plano) == 1 and "PC" in r.plano[0].texto


def test_grupo_aninhado_em_domain_admins_e_achado():
    r = analisar(ambiente(Grupos=[
        {"Nome": "TI", "Membros": ["usuario:joao"]},
        {"Nome": "Enterprise Admins", "Privilegiado": True, "Membros": ["grupo:TI"]}]))
    assert r.expostos == {"usuario:joao"}


def test_kerberoast_expoe_todas_as_contas():
    r = analisar(ambiente(usuarios=["a", "b", usuario("svc", ServicePrincipalNames=["HTTP/x"])],
                          ACLs=[{"Quem": "usuario:svc", "Direito": "DCSync", "Alvo": "dominio"}]))
    assert len(r.expostos) == 3


def test_conta_desabilitada_nao_participa():
    r = analisar(ambiente(usuarios=["a", usuario("svc", Enabled=False, ServicePrincipalNames=["HTTP/x"])],
                          ACLs=[{"Quem": "usuario:svc", "Direito": "DCSync", "Alvo": "dominio"}]))
    assert not r.expostos


def test_delegacao_irrestrita_so_fora_do_dc():
    pc = {"Name": "SRV", "TrustedForDelegation": True}
    admin = [{"Quem": "usuario:joao", "Computador": "SRV"}]
    r = analisar(ambiente(computadores=[pc], AdminsLocais=admin))
    assert any("delegação" in c.texto for c in r.plano)
    r = analisar(ambiente(computadores=[{**pc, "IsDomainController": True}]))
    assert r.relacoes_de_risco == 0


def test_direito_sem_sentido_vira_aviso():
    amb = ambiente(ACLs=[{"Quem": "usuario:joao", "Direito": "AddMember", "Alvo": "usuario:adm"}])
    assert "AddMember" in amb.avisos[0] and not analisar(amb).expostos


def test_nomes_ignoram_maiusculas():
    r = analisar(ambiente(ACLs=[{"Quem": "usuario:JOAO", "Direito": "GenericAll", "Alvo": "grupo:domain admins"}]))
    assert r.expostos == {"usuario:joao"}


def test_item_unico_do_convertto_json():
    """O PowerShell grava lista de um item como objeto solto."""
    amb = montar({"Meta": META, "Users": usuario("a"), "PrivilegedGroups": {"Domain Admins": "adm"}}, None)
    assert "usuario:adm" in amb.administradores and "usuario:a" in amb.origens


def test_custo_configuravel_muda_o_plano():
    snap, rel = gerar()
    normal = analisar(montar(snap, rel))
    caro = analisar(montar(snap, rel, {"Sessao": 50}))
    assert sum("Impedir logon" in c.texto for c in caro.plano) < sum("Impedir logon" in c.texto for c in normal.plano)
    assert caro.plano[-1].expostos_depois == 0


@pytest.mark.parametrize("snapshot, relacoes, custos", [
    ({}, {}, None),
    ({"Meta": META}, {"ACLs": [{"Quem": "joao", "Direito": "GenericAll", "Alvo": "dominio"}]}, None),
    ({"Meta": META}, None, {"ControlaDominio": 1}),
    ({"Meta": META}, None, {"Sessao": 0}),
])
def test_entrada_invalida(snapshot, relacoes, custos):
    with pytest.raises(ErroDeDados):
        montar(snapshot, relacoes, custos)


# --- demo e relatório ---

def test_numeros_da_demo_citados_no_readme(demo):
    assert len(demo.ambiente.origens) == len(demo.expostos) == 382
    assert demo.relacoes_de_risco == 104
    assert [c.expostos_depois for c in demo.plano] == sorted([c.expostos_depois for c in demo.plano], reverse=True)
    assert len(demo.plano) == 5 and demo.plano[-1].expostos_depois == 0


def test_nenhuma_correcao_do_plano_e_dispensavel(demo):
    g, todas = demo.ambiente.grafo, {c.aresta for c in demo.plano}
    for i in todas:
        assert demo.ambiente.origens & g.quem_alcanca(demo.ambiente.alvo, todas - {i})


def test_corrigir_nos_dados_zera_de_verdade():
    """Aplica o plano nos dados de entrada e analisa do zero."""
    snap, rel = copy.deepcopy(gerar())
    amb = montar(snap, rel)
    fechar = {(a.origem, a.destino) for a in (amb.grafo.arestas[c.aresta] for c in analisar(amb).plano)}
    rel["Sessoes"] = [s for s in rel["Sessoes"]
                      if (f"computador:{s['Computador'].lower()}", f"usuario:{s['Usuario']}") not in fechar]
    rel["ACLs"] = [a for a in rel["ACLs"] if (a["Quem"].lower(), amb.alvo) not in fechar or a["Alvo"] != "dominio"]
    for c in snap["Computers"]:
        if (f"computador:{c['Name'].lower()}", amb.alvo) in fechar:
            c["TrustedForDelegation"] = False
    assert not analisar(montar(snap, rel)).expostos


def test_html_nao_executa_nome_malicioso(tmp_path):
    mau = "</script><img src=x onerror=alert(1)>"
    r = analisar(ambiente(usuarios=[mau], ACLs=[{"Quem": "usuario:" + mau, "Direito": "DCSync", "Alvo": "dominio"}]))
    html = gravar(r, tmp_path)["html"].read_text(encoding="utf-8")
    assert mau not in html and html.count("</script>") == 2
    dados = json.loads(re.search(r'application/json">(.*?)</script>', html, re.S).group(1))
    assert mau in dados["contas"]


def test_csv_nao_vira_formula(tmp_path):
    r = analisar(ambiente(usuarios=["=cmd"], ACLs=[{"Quem": "usuario:=cmd", "Direito": "DCSync", "Alvo": "dominio"}]))
    with gravar(r, tmp_path)["csv"].open(encoding="utf-8-sig") as arq:
        assert all(c[:1] != "=" for linha in csv.reader(arq, delimiter=";") for c in linha)


def test_cli(tmp_path, capsys):
    assert main(["demo", "--saida", str(tmp_path), "--conta", "nao.existe"]) == 0
    assert "382 de 382" in capsys.readouterr().out
    base = ["analisar", "--snapshot", str(tmp_path / "demo-snapshot.json"),
            "--relacoes", str(tmp_path / "demo-relacoes.json"), "--saida", str(tmp_path)]
    assert main(base) == 0
    assert main([*base, "--max-expostos", "0"]) == 2
    assert main(["analisar", "--snapshot", str(tmp_path / "nada.json")]) == 1


def test_todo_tipo_tem_texto():
    for nome, t in TIPOS.items():
        assert t.risco and (t.correcao or t.custo is None), nome
