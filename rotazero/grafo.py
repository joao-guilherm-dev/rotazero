"""Grafo dirigido e os três algoritmos do projeto: alcance, caminho mínimo e corte mínimo.

Só biblioteca padrão. As arestas são indexadas por posição, e "fechar" uma relação é
passar o índice dela no conjunto `fechadas`: o grafo em si nunca é alterado.
"""

import heapq
from collections import deque
from dataclasses import dataclass, field

INFINITO = float("inf")


@dataclass(frozen=True)
class Aresta:
    origem: str
    destino: str
    tipo: str
    esforco: int
    custo: int | None  # None = não removível


@dataclass
class Grafo:
    arestas: list[Aresta] = field(default_factory=list)
    saidas: dict[str, list[int]] = field(default_factory=dict)
    entradas: dict[str, list[int]] = field(default_factory=dict)
    _vistas: set[tuple[str, str, str]] = field(default_factory=set)

    def no(self, nome: str) -> None:
        self.saidas.setdefault(nome, [])
        self.entradas.setdefault(nome, [])

    def ligar(self, aresta: Aresta) -> None:
        chave = (aresta.origem, aresta.destino, aresta.tipo)
        if aresta.origem == aresta.destino or chave in self._vistas:
            return
        self._vistas.add(chave)
        self.no(aresta.origem)
        self.no(aresta.destino)
        self.saidas[aresta.origem].append(len(self.arestas))
        self.entradas[aresta.destino].append(len(self.arestas))
        self.arestas.append(aresta)

    def quem_alcanca(self, alvo: str, fechadas: frozenset[int] | set[int] = frozenset()) -> set[str]:
        """Todos os nós com algum caminho até o alvo (BFS de trás para frente)."""
        vistos, fila = {alvo}, deque([alvo])
        while fila:
            for i in self.entradas.get(fila.popleft(), ()):
                origem = self.arestas[i].origem
                if i not in fechadas and origem not in vistos:
                    vistos.add(origem)
                    fila.append(origem)
        return vistos

    def alcancados_por(self, origens: set[str]) -> set[str]:
        vistos, fila = set(origens), deque(origens)
        while fila:
            for i in self.saidas.get(fila.popleft(), ()):
                destino = self.arestas[i].destino
                if destino not in vistos:
                    vistos.add(destino)
                    fila.append(destino)
        return vistos

    def proximo_passo(self, alvo: str, fechadas: frozenset[int] | set[int] = frozenset()) -> dict[str, int]:
        """Dijkstra a partir do alvo: para cada nó, a aresta que inicia o caminho mais fácil."""
        distancia: dict[str, int] = {alvo: 0}
        passo: dict[str, int] = {}
        heap = [(0, alvo)]
        while heap:
            d, no = heapq.heappop(heap)
            if d > distancia[no]:
                continue
            for i in self.entradas.get(no, ()):
                a = self.arestas[i]
                nova = d + a.esforco
                if i not in fechadas and nova < distancia.get(a.origem, INFINITO):
                    distancia[a.origem] = nova
                    passo[a.origem] = i
                    heapq.heappush(heap, (nova, a.origem))
        return passo

    def caminho(self, origem: str, alvo: str, passo: dict[str, int]) -> list[int]:
        rota, no = [], origem
        while no != alvo:
            if no not in passo:
                return []
            rota.append(passo[no])
            no = self.arestas[passo[no]].destino
        return rota

    def corte_minimo(self, origens: set[str], alvo: str) -> list[int] | None:
        """Menor conjunto (em custo) de relações que, fechadas, isolam `origens` do `alvo`.

        Teorema do fluxo máximo / corte mínimo, com o algoritmo de Dinic. Devolve None se
        algum caminho só usa relações não removíveis. Entre cortes de mesmo custo, prefere
        o que tem menos correções; entre esses, o mais perto do alvo.
        """
        uteis = self.alcancados_por(origens) & self.quem_alcanca(alvo)
        if not (origens & uteis):
            return []
        if alvo in origens:
            return None
        indice = {n: k for k, n in enumerate(sorted(uteis))}
        fonte, destino = len(indice), indice[alvo]
        adj: list[list[int]] = [[] for _ in range(len(indice) + 1)]
        para: list[int] = []
        cap: list[int] = []

        arestas_uteis = [
            (i, a) for i, a in enumerate(self.arestas) if a.origem in indice and a.destino in indice]
        # Cada custo vira custo * escala + 1: o "+1" desempata por quantidade de correções.
        escala = len(arestas_uteis) + 1
        sem_limite = sum((a.custo or 0) * escala + 1 for _, a in arestas_uteis) + 1

        def add(u: int, v: int, c: int) -> None:
            adj[u].append(len(para))
            para.append(v)
            cap.append(c)
            adj[v].append(len(para))
            para.append(u)
            cap.append(0)

        for _, a in arestas_uteis:
            add(indice[a.origem], indice[a.destino],
                sem_limite if a.custo is None else a.custo * escala + 1)
        for o in sorted(origens & uteis):
            add(fonte, indice[o], sem_limite)

        fluxo = 0
        while True:
            nivel = [-1] * len(adj)
            nivel[fonte] = 0
            fila = deque([fonte])
            while fila:
                u = fila.popleft()
                for e in adj[u]:
                    if cap[e] and nivel[para[e]] < 0:
                        nivel[para[e]] = nivel[u] + 1
                        fila.append(para[e])
            if nivel[destino] < 0:
                break
            ponteiro = [0] * len(adj)
            while True:  # DFS iterativa: domínios grandes estourariam a recursão
                pilha: list[int] = []
                u = fonte
                while u != destino:
                    while ponteiro[u] < len(adj[u]):
                        e = adj[u][ponteiro[u]]
                        if cap[e] and nivel[para[e]] == nivel[u] + 1:
                            break
                        ponteiro[u] += 1
                    if ponteiro[u] < len(adj[u]):
                        pilha.append(adj[u][ponteiro[u]])
                        u = para[pilha[-1]]
                    elif pilha:
                        u = para[pilha.pop() ^ 1]
                        ponteiro[u] += 1
                    else:
                        break
                if u != destino:
                    break
                gargalo = min(cap[e] for e in pilha)
                for e in pilha:
                    cap[e] -= gargalo
                    cap[e ^ 1] += gargalo
                fluxo += gargalo
                if fluxo >= sem_limite:
                    return None

        # Lado do alvo no grafo residual: quem ainda consegue mandar fluxo até ele.
        lado_alvo, fila = {destino}, deque([destino])
        while fila:
            v = fila.popleft()
            for e in adj[v]:
                if cap[e ^ 1] and para[e] not in lado_alvo:
                    lado_alvo.add(para[e])
                    fila.append(para[e])
        return [i for i, a in arestas_uteis
                if indice[a.origem] not in lado_alvo and indice[a.destino] in lado_alvo]
