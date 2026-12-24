<#
.SYNOPSIS
    Coleta do Active Directory as relações que o RotaZero analisa. SOMENTE LEITURA.
.DESCRIPTION
    Lê grupos e permissões (ACLs) pelo módulo ActiveDirectory (RSAT) e grava relacoes.json.

    Administradores locais e sessões não ficam no AD. Em vez de varrer as máquinas da rede,
    o script aceita dois CSVs que você exporta do seu inventário (Intune, SCCM, GPO, eventos 4624):
      -AdminsLocaisCsv   colunas: Quem;Computador     (ex.: grupo:Suporte N1;EST-001)
      -SessoesCsv        colunas: Usuario;Computador  (ex.: adm.renata;SRV-SQL01)
.EXAMPLE
    .\Export-RotaZeroRelacoes.ps1 -Saida .\relacoes.json -SessoesCsv .\sessoes.csv
#>
[CmdletBinding()]
param(
    [string]$Saida = '.\relacoes.json',
    [string]$AdminsLocaisCsv,
    [string]$SessoesCsv,
    [string]$Servidor
)

Set-StrictMode -Version 2.0

$GuidVazio = '00000000-0000-0000-0000-000000000000'
$GuidTrocarSenha = '00299570-246d-11d0-a768-00aa006e0529'
$GuidMember = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
$GuidReplicarTudo = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'

function ConvertTo-RotaZeroDireito {
    <# Traduz uma entrada de ACL nos direitos que o RotaZero conhece. Função pura, sem AD. #>
    param(
        [Parameter(Mandatory)]$Regra,
        [Parameter(Mandatory)][ValidateSet('usuario', 'grupo', 'computador', 'dominio')][string]$TipoAlvo
    )
    if ("$($Regra.AccessControlType)" -ne 'Allow') { return }
    # InheritOnly: vale para os filhos do objeto, não para o objeto em si
    if ("$($Regra.PropagationFlags)" -match 'InheritOnly') { return }
    $direitos = "$($Regra.ActiveDirectoryRights)" -split ',\s*'
    $guid = "$($Regra.ObjectType)".ToLowerInvariant()

    if ($direitos -contains 'GenericAll' -and $guid -eq $GuidVazio) { 'GenericAll'; return }
    if ($direitos -contains 'WriteDacl') { 'WriteDacl' }
    if ($direitos -contains 'WriteOwner') { 'WriteOwner' }
    if ($TipoAlvo -ne 'dominio' -and
        ($direitos -contains 'GenericWrite' -or ($direitos -contains 'WriteProperty' -and $guid -eq $GuidVazio))) {
        'GenericWrite'
    }
    if ($TipoAlvo -eq 'grupo' -and $guid -eq $GuidMember -and
        ($direitos -contains 'WriteProperty' -or $direitos -contains 'Self')) { 'AddMember' }
    if ($direitos -contains 'ExtendedRight') {
        if ($TipoAlvo -eq 'usuario' -and $guid -in $GuidVazio, $GuidTrocarSenha) { 'ForceChangePassword' }
        if ($TipoAlvo -eq 'dominio' -and $guid -in $GuidVazio, $GuidReplicarTudo) { 'DCSync' }
    }
}

function Test-RotaZeroSidEsperado {
    <# Donos legítimos de permissão ampla: aparecem em todo objeto e só fariam barulho. #>
    param([string]$Sid, [string]$SidDominio)
    $fixos = 'S-1-5-18', 'S-1-5-10', 'S-1-3-0', 'S-1-5-9', 'S-1-5-32-544'
    if ($fixos -contains $Sid) { return $true }
    # Domain Admins, DCs, Schema/Enterprise Admins, Key Admins (inclusive da raiz da floresta)
    return $Sid -match '^S-1-5-21-[\d-]+-(498|512|516|518|519|526|527)$'
}

function ConvertFrom-RotaZeroCsv {
    param([string]$Caminho, [string[]]$Colunas)
    $linhas = @(Import-Csv -Path $Caminho -Delimiter ';' -Encoding UTF8)
    foreach ($linha in $linhas) {
        foreach ($coluna in $Colunas) {
            if (-not $linha.PSObject.Properties[$coluna]) { throw "$Caminho precisa das colunas: $($Colunas -join ';')" }
        }
        $linha | Select-Object -Property $Colunas
    }
}

function Get-RotaZeroRelacao {
    param([hashtable]$Ad)
    $dominio = Get-ADDomain @Ad
    $sidDominio = $dominio.DomainSID.Value
    $privilegiados = @("$sidDominio-512", "$sidDominio-518", "$sidDominio-519",
        'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')

    # Mapas para traduzir DN e SID em referência ("usuario:fulano")
    $porDn = @{}; $porSid = @{}; $objetos = New-Object System.Collections.Generic.List[object]
    $registrar = {
        param($Item, $Tipo, $Nome)
        $ref = "${Tipo}:$Nome"
        $porDn[$Item.DistinguishedName] = $ref
        $porSid[$Item.SID.Value] = $ref
        $objetos.Add([pscustomobject]@{ Ref = $ref; Tipo = $Tipo; Acl = $Item.nTSecurityDescriptor })
    }
    Write-Verbose 'Lendo contas, computadores e grupos...'
    foreach ($u in Get-ADUser @Ad -Filter * -Properties nTSecurityDescriptor) { & $registrar $u 'usuario' $u.SamAccountName }
    foreach ($c in Get-ADComputer @Ad -Filter * -Properties nTSecurityDescriptor) { & $registrar $c 'computador' $c.Name }
    $grupos = @(Get-ADGroup @Ad -Filter * -Properties nTSecurityDescriptor, member)
    foreach ($g in $grupos) { & $registrar $g 'grupo' $g.Name }

    # Todo mundo está nestes; viram um nó só
    foreach ($sid in 'S-1-1-0', 'S-1-5-11', "$sidDominio-513") { $porSid[$sid] = 'grupo:Usuários autenticados' }

    $saidaGrupos = foreach ($g in $grupos) {
        if ($g.SID.Value -eq "$sidDominio-513") { continue }
        $membros = @(foreach ($dn in $g.member) { if ($porDn.ContainsKey($dn)) { $porDn[$dn] } })
        $ehPrivilegiado = $privilegiados -contains $g.SID.Value
        if ($membros.Count -or $ehPrivilegiado) {
            [pscustomobject]@{ Nome = $g.Name; Privilegiado = $ehPrivilegiado; Membros = $membros }
        }
    }

    Write-Verbose 'Lendo permissões...'
    $raiz = Get-ADObject @Ad -Identity $dominio.DistinguishedName -Properties nTSecurityDescriptor
    $objetos.Add([pscustomobject]@{ Ref = 'dominio'; Tipo = 'dominio'; Acl = $raiz.nTSecurityDescriptor })
    $vistos = @{}
    $acls = foreach ($o in $objetos) {
        if (-not $o.Acl) { continue }
        foreach ($regra in $o.Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $sid = $regra.IdentityReference.Value
            if ((Test-RotaZeroSidEsperado $sid $sidDominio) -or -not $porSid.ContainsKey($sid)) { continue }
            foreach ($direito in ConvertTo-RotaZeroDireito -Regra $regra -TipoAlvo $o.Tipo) {
                $chave = "$sid|$direito|$($o.Ref)"
                if ($vistos.ContainsKey($chave)) { continue }
                $vistos[$chave] = $true
                [pscustomobject]@{ Quem = $porSid[$sid]; Direito = $direito; Alvo = $o.Ref }
            }
        }
    }

    [pscustomobject]@{
        Meta   = [pscustomobject]@{ Domain = $dominio.DNSRoot; CollectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        Grupos = @($saidaGrupos)
        ACLs   = @($acls)
    }
}

# Com ponto na frente (. .\arquivo.ps1) só carrega as funções; é assim que os testes usam.
if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    Import-Module ActiveDirectory
    $ad = @{}
    if ($Servidor) { $ad.Server = $Servidor }
    $dados = Get-RotaZeroRelacao -Ad $ad
    $admins = @(if ($AdminsLocaisCsv) { ConvertFrom-RotaZeroCsv $AdminsLocaisCsv 'Quem', 'Computador' })
    $sessoes = @(if ($SessoesCsv) { ConvertFrom-RotaZeroCsv $SessoesCsv 'Usuario', 'Computador' })
    $dados | Add-Member AdminsLocais $admins
    $dados | Add-Member Sessoes $sessoes
    $dados | ConvertTo-Json -Depth 6 | Set-Content -Path $Saida -Encoding UTF8
    Write-Output "Gravado: $Saida ($($dados.Grupos.Count) grupos, $($dados.ACLs.Count) permissões de risco)"
    if (-not $sessoes.Count) { Write-Warning 'Sem -SessoesCsv o RotaZero não enxerga credenciais em memória, a rota mais comum.' }
}
