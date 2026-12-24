"""Linha de comando."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analise import Resultado, analisar, descrever_rota
from .demo import gerar
from .modelo import ErroDeDados, ler_json, montar
from .relatorio import gravar


def _resumo(r: Resultado) -> None:
    amb = r.ambiente
    print(f"\n  {amb.dominio}: {len(r.expostos)} de {len(amb.origens)} contas comuns "
          f"({r.percentual:.0f}%) chegam a Domain Admin")
    print(f"  {r.relacoes_de_risco} relações de risco encontradas")
    if r.sem_solucao:
        print("  Sem corte possível: há rota só com relações estruturais. Revise os grupos privilegiados.")
    elif r.plano:
        print(f"\n  {len(r.plano)} correções fecham todas as rotas:\n")
        for n, c in enumerate(r.plano, 1):
            print(f"  {n:>2}. {c.texto}\n      {c.mitre:<10} contas ainda expostas: {c.expostos_depois}")
    else:
        print("  Nenhuma rota encontrada com estes dados.")
    for aviso in amb.avisos[:10]:
        print(f"  aviso: {aviso}")


def main(argv: list[str] | None = None) -> int:
    for fluxo in (sys.stdout, sys.stderr):  # console do Windows em cp1252
        if hasattr(fluxo, "reconfigure"):
            fluxo.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="rotazero", description="Encontra e fecha os caminhos até o Domain Admin.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="comando", required=True)
    d = sub.add_parser("demo", help="analisa uma empresa fictícia de 400 contas")
    a = sub.add_parser("analisar", help="analisa dados reais")
    a.add_argument("--snapshot", help="snapshot do ADShield (Export-ADShieldSnapshot)")
    a.add_argument("--relacoes", help="relacoes.json do coletor")
    a.add_argument("--custos", help='JSON com o custo de corrigir cada tipo, ex.: {"Kerberoast": 5}')
    a.add_argument("--max-expostos", type=int, metavar="N",
                   help="sai com código 2 se houver mais que N contas expostas")
    for s in (d, a):
        s.add_argument("--saida", default="relatorio", help="pasta do relatório (padrão: relatorio)")
        s.add_argument("--conta", help="mostra a rota a partir desta conta")
    args = p.parse_args(argv)
    try:
        if args.comando == "demo":
            snapshot, relacoes, custos = *gerar(), None
            Path(args.saida).mkdir(parents=True, exist_ok=True)
            for nome, dados in (("demo-snapshot.json", snapshot), ("demo-relacoes.json", relacoes)):
                (Path(args.saida) / nome).write_text(json.dumps(dados, ensure_ascii=False, indent=1), encoding="utf-8")
        else:
            if not (args.snapshot or args.relacoes):
                p.error("informe --snapshot, --relacoes ou os dois")
            snapshot = ler_json(args.snapshot) if args.snapshot else None
            relacoes = ler_json(args.relacoes) if args.relacoes else None
            custos = ler_json(args.custos) if args.custos else None
        r = analisar(montar(snapshot, relacoes, custos))
        saidas = gravar(r, args.saida)
    except KeyError as erro:
        print(f"erro: faltou o campo {erro} em um dos arquivos", file=sys.stderr)
        return 1
    except (ErroDeDados, OSError) as erro:
        print(f"erro: {erro}", file=sys.stderr)
        return 1
    _resumo(r)
    if args.conta:
        rota = r.rotas[0].get("usuario:" + args.conta.lower())
        print(f"\n  Rota a partir de {args.conta}:")
        for passo in descrever_rota(r.ambiente, rota) if rota else ["nenhuma"]:
            print(f"   -> {passo}")
    print(f"\n  Relatório: {saidas['html']}\n")
    limite = getattr(args, "max_expostos", None)
    return 2 if limite is not None and len(r.expostos) > limite else 0
