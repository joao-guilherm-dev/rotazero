"""Responde: quem consegue virar Domain Admin, por onde, e quais correções acabam com isso."""

from dataclasses import dataclass

from .modelo import Ambiente
from .relacoes import TIPOS


@dataclass
class Correcao:
    aresta: int
    texto: str
    risco: str
    mitre: str
    custo: int
    expostos_depois: int


@dataclass
class Resultado:
    ambiente: Ambiente
    expostos: set[str]
    plano: list[Correcao]
    sem_solucao: bool
    relacoes_de_risco: int
    # rotas[k]: para cada origem exposta depois de k correções, seu caminho mais fácil
    rotas: list[dict[str, list[int]]]

    @property
    def percentual(self) -> float:
        total = len(self.ambiente.origens)
        return 100 * len(self.expostos) / total if total else 0.0


def frase(amb: Ambiente, indice: int, modelo: str) -> str:
    a = amb.grafo.arestas[indice]
    return modelo.format(o=amb.nome(a.origem), d=amb.nome(a.destino))


def analisar(amb: Ambiente) -> Resultado:
    g, alvo, origens = amb.grafo, amb.alvo, amb.origens

    def expostos(fechadas: set[int]) -> set[str]:
        return origens & g.quem_alcanca(alvo, fechadas)

    def rotas(fechadas: set[int]) -> dict[str, list[int]]:
        passo = g.proximo_passo(alvo, fechadas)
        return {o: r for o in sorted(origens) if (r := g.caminho(o, alvo, passo))}

    corte = g.corte_minimo(origens, alvo)
    restantes, fechadas = list(corte or []), set()
    plano, historico = [], [rotas(set())]
    # O corte diz QUAIS correções; a ordem vem de qual delas protege mais gente agora.
    while restantes:
        quantos = {i: len(expostos(fechadas | {i})) for i in restantes}
        melhor = min(restantes, key=lambda i: (quantos[i], g.arestas[i].custo, g.arestas[i].origem, i))
        restantes.remove(melhor)
        fechadas.add(melhor)
        tipo = TIPOS[g.arestas[melhor].tipo]
        plano.append(Correcao(melhor, frase(amb, melhor, tipo.correcao), frase(amb, melhor, tipo.risco),
                              tipo.mitre, g.arestas[melhor].custo, quantos[melhor]))
        historico.append(rotas(fechadas))

    risco = sum(1 for a in g.arestas if a.custo is not None and a.tipo not in ("MembroDe", "Sessao"))
    return Resultado(amb, expostos(set()), plano, corte is None, risco, historico)


def descrever_rota(amb: Ambiente, rota: list[int]) -> list[str]:
    return [frase(amb, i, TIPOS[amb.grafo.arestas[i].tipo].risco) for i in rota]
