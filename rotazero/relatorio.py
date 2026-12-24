"""Relatório HTML de arquivo único, JSON e CSV do plano."""

import csv
import html
import json
from collections import defaultdict
from pathlib import Path

from . import __version__
from .analise import Resultado, frase
from .relacoes import TIPOS

LIMITE_DE_NOS = 90


def _desenho(r: Resultado) -> dict:
    """Reduz o grafo ao que o mapa precisa: só as rotas usadas em alguma etapa do plano,
    com as contas que seguem exatamente as mesmas rotas somadas num nó só."""
    amb, arestas = r.ambiente, r.ambiente.grafo.arestas
    meio: set[str] = set()
    assinatura: dict[str, list] = defaultdict(lambda: [None] * len(r.rotas))
    for k, rotas in enumerate(r.rotas):
        for origem, rota in rotas.items():
            assinatura[origem][k] = arestas[rota[0]].destino
            meio.update(arestas[i].destino for i in rota)

    grupos: dict[tuple, list[str]] = defaultdict(list)
    for origem, passos in assinatura.items():
        # Conta que também é passagem para outras aparece sozinha no mapa
        chave = ("individual", origem) if origem in meio else ("grupo", *passos)
        grupos[chave].append(origem)
    representa = {}
    nos = {}
    for n, (chave, contas) in enumerate(sorted(grupos.items(), key=lambda kv: (-len(kv[1]), kv[1][0]))):
        ident = contas[0] if len(contas) == 1 else f"contas:{n}"
        for c in contas:
            representa[c] = ident
        nos[ident] = {"nome": amb.nome(contas[0]) if len(contas) == 1 else f"{len(contas)} contas",
                      "tipo": "usuario" if len(contas) == 1 else "contas", "inicio": chave[0] == "grupo"}
    for m in meio:
        if m not in representa:
            nos[m] = {"nome": amb.nome(m), "tipo": m.split(":", 1)[0], "inicio": False}

    ligacoes: dict[tuple, dict] = {}
    for k, rotas in enumerate(r.rotas):
        for rota in rotas.values():
            for i in rota:
                a = arestas[i]
                chave = (representa.get(a.origem, a.origem), representa.get(a.destino, a.destino), a.tipo)
                item = ligacoes.setdefault(chave, {"de": chave[0], "para": chave[1], "tipo": a.tipo,
                                                   "etapas": set(), "arestas": set()})
                item["etapas"].add(k)
                item["arestas"].add(i)

    # Coluna = distância até o domínio pelo caminho mais longo (limitada, caso haja ciclo)
    coluna = dict.fromkeys(nos, 0)
    for _ in range(len(nos)):
        mudou = False
        for lig in ligacoes.values():
            nova = coluna[lig["para"]] + 1
            if coluna[lig["de"]] < nova < len(nos):
                coluna[lig["de"]], mudou = nova, True
        if not mudou:
            break
    usadas = sorted(set(coluna.values()), reverse=True)
    inicio = -1 if any(n["inicio"] for n in nos.values()) else 0
    for n, no in nos.items():
        no["x"] = 0 if no["inicio"] else usadas.index(coluna[n]) - inicio - (1 if inicio else 0)
    # Compacta colunas vazias
    mapa = {x: i for i, x in enumerate(sorted({no["x"] for no in nos.values()}))}
    colunas: dict[int, list[str]] = defaultdict(list)
    for n, no in nos.items():
        no["x"] = mapa[no["x"]]
        colunas[no["x"]].append(n)
    # Ordem vertical por baricentro, da direita para a esquerda e de volta
    y = {n: float(i) for ns in colunas.values() for i, n in enumerate(sorted(ns))}
    vizinhos: dict[str, list[str]] = defaultdict(list)
    for lig in ligacoes.values():
        vizinhos[lig["de"]].append(lig["para"])
        vizinhos[lig["para"]].append(lig["de"])
    altura = max((len(c) for c in colunas.values()), default=1)
    for rodada in range(12):
        for x in sorted(colunas, reverse=rodada % 2 == 0):
            ns = sorted(colunas[x], key=lambda n: (sum(y[v] for v in vizinhos[n]) / max(1, len(vizinhos[n])), n))
            for i, n in enumerate(ns):
                y[n] = (i + 0.5) * altura / len(ns)
    for n, no in nos.items():
        no["y"] = round(y[n], 3)
    corrigida_em = {c.aresta: k for k, c in enumerate(r.plano)}
    return {
        "nos": nos, "colunas": len(colunas), "linhas": altura,
        "ligacoes": [{**lig, "etapas": sorted(lig["etapas"]),
                      "corte": min((corrigida_em[i] for i in lig["arestas"] if i in corrigida_em), default=None),
                      "arestas": None} for lig in ligacoes.values()],
        "representa": representa,
    }


def dados_json(r: Resultado) -> dict:
    amb = r.ambiente
    return {
        "ferramenta": f"RotaZero {__version__}", "dominio": amb.dominio,
        "contas_comuns": len(amb.origens), "contas_expostas": len(r.expostos),
        "percentual_exposto": round(r.percentual, 1), "relacoes_de_risco": r.relacoes_de_risco,
        "sem_solucao": r.sem_solucao, "avisos": amb.avisos,
        "plano": [{"ordem": n, "correcao": c.texto, "risco": c.risco, "mitre": c.mitre, "custo": c.custo,
                   "expostos_depois": c.expostos_depois} for n, c in enumerate(r.plano, 1)],
    }


def _seguro(texto: str) -> str:
    """Evita que nome de conta vire fórmula ao abrir o CSV no Excel."""
    return "'" + texto if texto[:1] in "=+-@\t\r" else texto


def gravar(r: Resultado, pasta: str | Path) -> dict[str, Path]:
    pasta = Path(pasta)
    pasta.mkdir(parents=True, exist_ok=True)
    saidas = {"html": pasta / "rotazero.html", "json": pasta / "rotazero.json", "csv": pasta / "plano.csv"}
    dados = dados_json(r)
    saidas["json"].write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
    with saidas["csv"].open("w", newline="", encoding="utf-8-sig") as arq:
        w = csv.writer(arq, delimiter=";")
        w.writerow(["ordem", "correcao", "risco", "mitre", "custo", "contas_expostas_depois"])
        for p in dados["plano"]:
            w.writerow([p["ordem"], _seguro(p["correcao"]), _seguro(p["risco"]), p["mitre"], p["custo"],
                        p["expostos_depois"]])

    desenho = _desenho(r)
    if len(desenho["nos"]) > LIMITE_DE_NOS:
        desenho = {**desenho, "nos": {}, "ligacoes": [], "grande": len(desenho["nos"])}
    amb = r.ambiente
    textos: dict[int, str] = {}
    contas = {}
    for k, rotas in enumerate(r.rotas):
        for origem, rota in rotas.items():
            contas.setdefault(amb.nome(origem), [None] * len(r.rotas))[k] = rota
            for i in rota:
                textos.setdefault(i, frase(amb, i, TIPOS[amb.grafo.arestas[i].tipo].risco))
    pagina = {**dados, "desenho": desenho, "contas": contas, "textos": textos,
              "ids": {amb.nome(o): o for o in amb.origens}}
    # "<" escapado: um nome de conta com </script> não consegue sair do bloco JSON
    bruto = json.dumps(pagina, ensure_ascii=False).replace("<", "\\u003c")
    modelo = (Path(__file__).parent / "modelo.html").read_text(encoding="utf-8")
    saidas["html"].write_text(
        modelo.replace("{{TITULO}}", html.escape(amb.dominio)).replace("{{DADOS}}", bruto), encoding="utf-8")
    return saidas
