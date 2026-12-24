BeforeAll {
    $script:Arquivo = Join-Path $PSScriptRoot '../coletor/Export-RotaZeroRelacoes.ps1'
    . $script:Arquivo

    function New-Regra($Direitos, $Guid = '00000000-0000-0000-0000-000000000000', $Tipo = 'Allow', $Propaga = 'None', $Sid = 'S-1-5-21-1-2-3-1101') {
        [pscustomobject]@{ ActiveDirectoryRights = $Direitos; ObjectType = $Guid; AccessControlType = $Tipo
            PropagationFlags = $Propaga; IdentityReference = [pscustomobject]@{ Value = $Sid } }
    }
    function New-Acl($Regras) {
        $acl = [pscustomobject]@{ Regras = @($Regras) }
        $acl | Add-Member ScriptMethod GetAccessRules { param($a, $b, $c) $this.Regras } -PassThru
    }
    function New-Objeto($Nome, $Rid, $Regras, $Member = @()) {
        [pscustomobject]@{ Name = $Nome; SamAccountName = $Nome; DistinguishedName = "CN=$Nome"; member = $Member
            SID = [pscustomobject]@{ Value = "S-1-5-21-1-2-3-$Rid" }; nTSecurityDescriptor = (New-Acl $Regras) }
    }
}

Describe 'ConvertTo-RotaZeroDireito' {
    It '<Direitos> em <Alvo> vira <Esperado>' -ForEach @(
        @{ Direitos = 'GenericAll'; Guid = '00000000-0000-0000-0000-000000000000'; Alvo = 'usuario'; Esperado = 'GenericAll' }
        @{ Direitos = 'ReadProperty, WriteDacl'; Guid = '00000000-0000-0000-0000-000000000000'; Alvo = 'dominio'; Esperado = 'WriteDacl' }
        @{ Direitos = 'ExtendedRight'; Guid = '00299570-246d-11d0-a768-00aa006e0529'; Alvo = 'usuario'; Esperado = 'ForceChangePassword' }
        @{ Direitos = 'ExtendedRight'; Guid = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; Alvo = 'dominio'; Esperado = 'DCSync' }
        @{ Direitos = 'WriteProperty'; Guid = 'bf9679c0-0de6-11d0-a285-00aa003049e2'; Alvo = 'grupo'; Esperado = 'AddMember' }
        @{ Direitos = 'ReadProperty, WriteProperty'; Guid = '00000000-0000-0000-0000-000000000000'; Alvo = 'computador'; Esperado = 'GenericWrite' }
    ) {
        ConvertTo-RotaZeroDireito -Regra (New-Regra $Direitos $Guid) -TipoAlvo $Alvo | Should -Be $Esperado
    }
    It 'ignora negação, herança só para filhos e leitura' {
        ConvertTo-RotaZeroDireito (New-Regra 'GenericAll' -Tipo 'Deny') 'usuario' | Should -BeNullOrEmpty
        ConvertTo-RotaZeroDireito (New-Regra 'GenericAll' -Propaga 'InheritOnly') 'usuario' | Should -BeNullOrEmpty
        ConvertTo-RotaZeroDireito (New-Regra 'GenericRead') 'grupo' | Should -BeNullOrEmpty
    }
}

Describe 'Get-RotaZeroRelacao com AD simulado' {
    BeforeAll {
        function Get-ADDomain { [pscustomobject]@{ DNSRoot = 'x.local'; DistinguishedName = 'DC=x'; DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' } } }
        function Get-ADUser { New-Objeto 'joao' 1101 @(); New-Objeto 'svc' 1102 @((New-Regra 'GenericAll'), (New-Regra 'GenericAll' -Sid 'S-1-5-21-1-2-3-512')) }
        function Get-ADComputer { New-Objeto 'SRV1' 1103 @() }
        function Get-ADGroup { New-Objeto 'Admins. do domínio' 512 @() @('CN=svc'); New-Objeto 'TI' 1200 @() @('CN=joao', 'CN=fora') }
        function Get-ADObject { [pscustomobject]@{ nTSecurityDescriptor = (New-Acl @((New-Regra 'WriteDacl' -Sid 'S-1-5-11'))) } }
        $script:R = Get-RotaZeroRelacao -Ad @{}
    }
    It 'reconhece grupo privilegiado pelo SID, mesmo em português' {
        ($R.Grupos | Where-Object Privilegiado).Nome | Should -Be 'Admins. do domínio'
    }
    It 'ignora membro que não conhece' { ($R.Grupos | Where-Object Nome -EQ 'TI').Membros | Should -Be 'usuario:joao' }
    It 'guarda só permissões de quem não deveria ter' {
        $R.ACLs.Count | Should -Be 2
        ($R.ACLs | Where-Object Alvo -EQ 'usuario:svc').Quem | Should -Be 'usuario:joao'
        ($R.ACLs | Where-Object Alvo -EQ 'dominio').Quem | Should -Be 'grupo:Usuários autenticados'
    }
}

Describe 'Somente leitura' {
    It 'não usa cmdlet que altera o AD' {
        Get-Content $Arquivo -Raw | Should -Not -Match '\b(Set|New|Remove|Add|Move|Enable|Disable|Unlock|Rename)-(AD\w+|Acl)\b'
    }
}
