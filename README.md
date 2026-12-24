# RotaZero

[![CI](https://github.com/joao-guilherm-dev/rotazero/actions/workflows/ci.yml/badge.svg)](https://github.com/joao-guilherm-dev/rotazero/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-zero-1f7a54)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![License](https://img.shields.io/badge/license-MIT-green)

**Mostra por onde uma conta comum chega a Domain Admin e calcula o menor conjunto de correções que fecha todas as rotas.**

> *EN: Defensive Active Directory attack-path analysis. Finds every route from ordinary accounts to Domain Admin and computes the minimum set of fixes that closes them all (max-flow/min-cut). Interactive offline HTML report, zero dependencies.*

![As rotas se fechando a cada correção](docs/demo.gif)

Na empresa fictícia da demo há 104 relações de risco e 382 contas comuns, e todas conseguem chegar a Domain Admin. **Cinco correções zeram as rotas.**

| Depois da correção | Contas ainda expostas |
|---|---|
| início | 382 |
| 1. tirar a sessão de `adm.renata` do servidor SQL | 262 |
| 2. tirar a sessão de `adm.otavio` do totem de vendas | 144 |
| 3. remover o `WriteDacl` do grupo do Exchange antigo | 57 |
| 4. trocar a delegação irrestrita do `SRV-APP01` | 17 |
| 5. tirar a sessão de `svc.backup` do servidor de arquivos | 0 |

## Por que existe

Relatório de auditoria entrega uma lista de 100 problemas e a equipe tem tempo para resolver 5. A pergunta útil é **quais 5**. Isso é um problema clássico de grafos, o corte mínimo, e tem resposta exata.

É a terceira peça de uma sequência:

| Projeto | Pergunta |
|---|---|
| [ADShield](https://github.com/joao-guilherm-dev/ADShield) | O que está mal configurado? |
| **RotaZero** | O que disso leva ao domínio, e o que corrigir primeiro? |
| [wazuh-ad-detections](https://github.com/joao-guilherm-dev/wazuh-ad-detections) | E se alguém tentar mesmo assim, eu fico sabendo? |

## Testar agora, sem AD

```bash
git clone https://github.com/joao-guilherm-dev/rotazero && cd rotazero
python -m rotazero demo
```

Abra `relatorio/rotazero.html`. Dá para aplicar as correções uma a uma e pesquisar uma conta para ver a rota que sai dela.

## Usar no seu domínio

```powershell
# 1. Contas e computadores, com o ADShield
Export-ADShieldSnapshot -Path .\snapshot.json

# 2. Grupos e permissões (somente leitura, exige RSAT)
.\coletor\Export-RotaZeroRelacoes.ps1 -SessoesCsv .\sessoes.csv -AdminsLocaisCsv .\admins.csv

# 3. Análise, em qualquer máquina
python -m rotazero analisar --snapshot snapshot.json --relacoes relacoes.json
```

Sessões e administradores locais não ficam no AD. Em vez de varrer as máquinas da rede, o RotaZero recebe um CSV do inventário que você já tem (Intune, SCCM, GPO ou eventos 4624). Os modelos estão em [`exemplos/`](exemplos).

> **Estado do coletor:** os testes rodam contra um AD simulado. Ainda não foi validado num domínio de produção; comece por um laboratório.

Outras opções:

- `--conta ana.silva` mostra a rota dela no terminal.
- `--max-expostos 0` sai com código 2 se alguém estiver exposto. Serve para tarefa agendada.
- `--custos custos.json` ajusta o esforço de cada correção à sua realidade, por exemplo `{"Kerberoast": 5}`. O plano muda junto.

## Como funciona

```mermaid
flowchart LR
    A[Snapshot do ADShield] --> G
    B[Grupos, ACLs, sessões] --> G[Grafo<br/>quem controla quem]
    G --> D[Dijkstra<br/>rota mais fácil de cada conta]
    G --> C[Corte mínimo<br/>quais correções]
    C --> O[Ordenação<br/>qual protege mais gente primeiro]
    D --> R[HTML · JSON · CSV]
    O --> R
```

1. **Grafo.** Cada conta, grupo e computador é um ponto. Cada relação que um invasor aproveita é uma ligação: `GenericAll`, `WriteDacl`, `ForceChangePassword`, DCSync, admin local, sessão aberta, Kerberoasting, AS-REP roasting e delegação irrestrita.
2. **Corte mínimo.** Cada ligação removível tem um custo de correção. Pelo teorema do fluxo máximo / corte mínimo (algoritmo de Dinic), sai o conjunto mais barato que separa as contas comuns do domínio.
3. **Ordem.** Dentro do plano, vem primeiro a correção que protege mais contas.

### Dá para confiar no resultado?

- Em 150 grafos aleatórios pequenos, o teste compara o corte com a resposta obtida por **força bruta**, testando todas as combinações.
- Outro teste aplica o plano nos dados de entrada, analisa tudo de novo e confere que ninguém ficou exposto.
- Outro confirma que nenhuma correção do plano é dispensável.

Num domínio sintético com 9.382 contas comuns e 28 mil relações, a análise levou 0,6 s.

## Limites

- O resultado vale para os dados coletados. Sessão que não está no CSV não aparece.
- Não cobre AD CS, relações de confiança entre domínios, controle de GPO nem delegação restrita.
- Kerberoasting é tratado como possível, mas depende de a senha ser fraca. Senha trocada há menos de um ano conta como rota mais difícil.
- Fechar rotas não substitui trocar senhas que podem já ter vazado.

Para análise ofensiva completa, a referência é o [BloodHound](https://github.com/SpecterOps/BloodHound). O RotaZero responde a uma pergunta mais estreita, do lado de quem corrige.

## Uso responsável

Tudo é somente leitura, e um teste garante que o coletor não usa nenhum cmdlet que altera o AD. Mesmo assim, **peça autorização antes de analisar um ambiente que não é seu**. O relatório é um mapa de ataque: guarde como informação confidencial (o `.gitignore` já bloqueia JSON e CSV).

## Desenvolvimento

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

173 testes em Python e 11 do coletor (Pester 5), com CI em Linux e Windows, PowerShell 5.1 e 7.

## Autor

**João Guilherme**, sysadmin Windows em São Luís/MA, com foco em automação, segurança e dados.

Licença [MIT](LICENSE).
