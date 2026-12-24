"""Empresa fictícia para demonstração: 400 contas, problemas plantados e muito ruído.

Tudo inventado e com semente fixa, então a demo é sempre igual. Os dados saem nos mesmos
formatos de um ambiente real (snapshot do ADShield + relacoes.json).
"""

import random

DOMINIO = "mare.local"
SETORES = {"Comercial": 118, "Logística": 86, "Produção": 74, "Financeiro": 41, "RH": 19,
           "Desenvolvimento": 16, "Suporte N1": 11, "Suporte N2": 6, "Infraestrutura": 4}
NOMES = ("ana bruno carla diego elisa fabio gabi hugo iris jonas karen lucas marta nilo olga paulo "
         "quim rosa saulo tania ugo vera wagner yara zeca").split()
SOBRENOMES = ("silva souza lima costa rocha alves dias melo nunes prado reis sales teles vale "
              "barros castro farias gomes").split()


def gerar(semente: int = 7) -> tuple[dict, dict]:
    rnd = random.Random(semente)
    combinacoes = [f"{n}.{s}" for n in NOMES for s in SOBRENOMES]
    rnd.shuffle(combinacoes)
    usuarios, computadores, grupos, acls, admins, sessoes = [], [], [], [], [], []

    def usuario(nome, spn=None, senha="2026-09-15", **extra):
        usuarios.append({"SamAccountName": nome, "Enabled": True, "PasswordLastSet": senha + "T12:00:00Z",
                         "ServicePrincipalNames": [spn] if spn else [], "DoesNotRequirePreAuth": False,
                         "TrustedForDelegation": False, **extra})

    def computador(nome, **extra):
        computadores.append({"Name": nome, "Enabled": True, "TrustedForDelegation": False,
                             "IsDomainController": False, **extra})

    def grupo(nome, membros, privilegiado=False):
        grupos.append({"Nome": nome, "Privilegiado": privilegiado, "Membros": membros})

    def acl(quem, direito, alvo):
        acls.append({"Quem": quem, "Direito": direito, "Alvo": alvo})

    def admin(quem, maquina):
        admins.append({"Quem": quem, "Computador": maquina})

    def sessao(quem, maquina):
        sessoes.append({"Usuario": quem, "Computador": maquina})

    # Pessoas, uma estação para cada
    pessoas = {}
    for setor, quantidade in SETORES.items():
        pessoas[setor] = [combinacoes.pop() for _ in range(quantidade)]
        for p in pessoas[setor]:
            usuario(p)
            estacao = f"EST-{len(computadores) + 1:03d}"
            computador(estacao)
            sessao(p, estacao)
        grupo(setor, [f"usuario:{p}" for p in pessoas[setor]])

    # Administração
    for a in ("adm.renata", "adm.otavio", "adm.celso"):
        usuario(a)
    grupo("Domain Admins", ["usuario:adm.renata", "usuario:adm.otavio", "usuario:adm.celso"], True)
    grupo("Backup Operators", ["usuario:svc.backup"], True)
    computador("DC01", IsDomainController=True, TrustedForDelegation=True)
    for s in ("SQL01", "ARQ01", "MAIL01", "APP01", "RH01", "WMS01", "IMP01", "WEB01", "TOTEM01"):
        computador("SRV-" + s, TrustedForDelegation=(s == "APP01"))

    # Contas de serviço
    usuario("svc.sql", "MSSQLSvc/srv-sql01.mare.local:1433", "2019-03-11")
    usuario("svc.web", "HTTP/srv-web01.mare.local", "2021-07-02")
    usuario("svc.wms", "HTTP/srv-wms01.mare.local", "2020-01-20")
    for s in ("svc.backup", "svc.folha", "svc.mail", "svc.impressao"):
        usuario(s)
    usuario("svc.legado", DoesNotRequirePreAuth=True, senha="2018-05-05")

    # --- Problemas plantados ---
    # 1. SPN com senha de 2019 -> admin do SQL -> onde um Domain Admin deixou sessão aberta
    grupo("Admins SQL", ["usuario:svc.sql"])
    admin("grupo:Admins SQL", "SRV-SQL01")
    sessao("adm.renata", "SRV-SQL01")
    # 2. Comercial é admin do totem de vendas, configurado com a conta do Domain Admin
    admin("grupo:Comercial", "SRV-TOTEM01")
    sessao("adm.otavio", "SRV-TOTEM01")
    # 3. "O sistema de etiquetas pedia": Logística admin do servidor de e-mail antigo
    admin("grupo:Logística", "SRV-MAIL01")
    sessao("svc.mail", "SRV-MAIL01")
    grupo("Exchange Legado", ["usuario:svc.mail"])
    acl("grupo:Exchange Legado", "WriteDacl", "dominio")
    # 4. RH redefine a senha da conta da folha, que é admin de servidor com delegação irrestrita
    acl("grupo:RH", "ForceChangePassword", "usuario:svc.folha")
    admin("usuario:svc.folha", "SRV-APP01")
    admin("grupo:Desenvolvimento", "SRV-APP01")
    # 5. Suporte N1 controla o grupo do N2, que administra o servidor onde roda o backup
    acl("grupo:Suporte N1", "GenericAll", "grupo:Suporte N2")
    admin("grupo:Suporte N2", "SRV-ARQ01")
    sessao("svc.backup", "SRV-ARQ01")

    # --- Ruído: relações arriscadas que não levam ao domínio ---
    for maquina in rnd.sample([c["Name"] for c in computadores if c["Name"].startswith("EST")], 46):
        admin("grupo:Suporte N1", maquina)
    comuns = [p for s in ("Produção", "Financeiro") for p in pessoas[s]]
    for _ in range(38):
        dono, alvo = rnd.sample(comuns, 2)
        acl(f"usuario:{dono}", rnd.choice(["GenericAll", "GenericWrite", "WriteOwner", "ForceChangePassword"]),
            f"usuario:{alvo}")
    for direito, alvo in (("AddMember", "Produção"), ("GenericWrite", "Financeiro"), ("WriteOwner", "RH")):
        acl("grupo:Infraestrutura", direito, f"grupo:{alvo}")
    admin("usuario:svc.web", "SRV-WEB01")
    admin("usuario:svc.wms", "SRV-WMS01")
    admin("grupo:Financeiro", "SRV-IMP01")
    sessao("svc.impressao", "SRV-IMP01")

    meta = {"Domain": DOMINIO, "CollectedAt": "2026-12-01T12:00:00Z", "Note": "Empresa fictícia (demo)"}
    return ({"Meta": meta, "Users": usuarios, "Computers": computadores},
            {"Meta": meta, "Grupos": grupos, "ACLs": acls, "AdminsLocais": admins, "Sessoes": sessoes})
