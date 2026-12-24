"""Catálogo dos tipos de relação: o que o atacante ganha e como o defensor corrige.

esforco: dificuldade para o atacante (1 = trivial). Define o caminho mais provável.
custo:   trabalho para o defensor corrigir (1 = minutos). None = não dá para remover,
         porque faz parte do funcionamento normal do domínio.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class TipoRelacao:
    esforco: int
    custo: int | None
    risco: str
    correcao: str
    mitre: str = ""


TIPOS: dict[str, TipoRelacao] = {
    "MembroDe": TipoRelacao(
        1, 3, "{o} faz parte de {d}", "Tirar {o} do grupo {d}", "T1078.002"),
    "AdminLocal": TipoRelacao(
        1, 2, "{o} é administrador local de {d}",
        "Remover {o} dos administradores locais de {d}", "T1078.003"),
    "Sessao": TipoRelacao(
        2, 1, "{d} deixa credencial na memória de {o}",
        "Impedir logon de {d} em {o} (GPO de negação de logon / conta separada por camada)",
        "T1003.001"),
    "GenericAll": TipoRelacao(
        1, 1, "{o} tem controle total sobre {d}", "Remover GenericAll de {o} sobre {d}", "T1098"),
    "GenericWrite": TipoRelacao(
        2, 1, "{o} altera atributos de {d}", "Remover GenericWrite de {o} sobre {d}", "T1098"),
    "WriteDacl": TipoRelacao(
        1, 1, "{o} muda as permissões de {d}", "Remover WriteDacl de {o} sobre {d}", "T1222.001"),
    "WriteOwner": TipoRelacao(
        2, 1, "{o} pode virar dono de {d}", "Remover WriteOwner de {o} sobre {d}", "T1222.001"),
    "ForceChangePassword": TipoRelacao(
        1, 1, "{o} troca a senha de {d} sem saber a atual",
        "Remover de {o} o direito de redefinir a senha de {d}", "T1098"),
    "AddMember": TipoRelacao(
        1, 1, "{o} adiciona qualquer conta em {d}",
        "Remover de {o} a escrita no atributo member de {d}", "T1098.007"),
    "DCSync": TipoRelacao(
        1, 1, "{o} replica os hashes de {d}",
        "Remover de {o} o direito de replicação em {d}", "T1003.006"),
    "Kerberoast": TipoRelacao(
        3, 2, "qualquer conta pede o ticket de {d} e tenta quebrar a senha offline",
        "Migrar {d} para gMSA (ou senha aleatória de 25+ caracteres)", "T1558.003"),
    "ASREPRoast": TipoRelacao(
        3, 1, "o hash de {d} sai sem autenticação",
        "Exigir pré-autenticação Kerberos em {d}", "T1558.004"),
    "DelegacaoIrrestrita": TipoRelacao(
        2, 2, "{o} guarda o TGT de quem se conecta nele",
        "Trocar a delegação irrestrita de {o} por delegação restrita", "T1558"),
    # Estruturais: existem em qualquer domínio e não são "problema a corrigir".
    "ContaDoDominio": TipoRelacao(1, None, "{o} é uma conta do domínio", ""),
    "AdminPorFuncao": TipoRelacao(1, None, "{o} é administrador por função", ""),
    "ControlaDominio": TipoRelacao(1, None, "{o} controla o domínio", ""),
}

ACL_POR_ALVO = {
    "usuario": {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "ForceChangePassword"},
    "grupo": {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "AddMember"},
    "computador": {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"},
    "dominio": {"GenericAll", "WriteDacl", "WriteOwner", "DCSync"},
}
