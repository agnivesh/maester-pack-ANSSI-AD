BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:guid = '0feb936f-47b3-49f2-9386-1dedc2c23765'

    function Get-Guid {
        param([object[]] $Row, [string] $Name = 'myClass')
        InModuleScope Maester -Parameters @{ Row = $Row; Name = $Name } {
            param($Row, $Name)
            Get-MtAnssiAdSchemaGuid -Row $Row -Name $Name
        }
    }

    function Get-Row {
        param([AllowNull()] [object] $Bytes, [string] $Name = 'MYCLASS')
        $attribute = @{ lDAPDisplayName = @($Name) }
        if ($null -ne $Bytes) { $attribute['schemaIDGUID'] = @(, $Bytes) }
        [PSCustomObject]@{ DistinguishedName = 'CN=x'; Attribute = $attribute }
    }
}

Describe 'Get-MtAnssiAdSchemaGuid' {
    It 'turns the bytes into the GUID, finding the name without regard to case' {
        Get-Guid -Row (Get-Row -Bytes ([guid]$guid).ToByteArray()) | Should -Be $guid
    }

    It 'returns an empty string when the <Case> is missing' -ForEach @(
        @{ Case = 'row' }
        @{ Case = 'value' }
        @{ Case = 'right length' }
        @{ Case = 'name' }
    ) {
        $rows = @(switch ($Case) {
            'row' { @() }
            'value' { @(Get-Row -Bytes $null) }
            'right length' { @(Get-Row -Bytes ([byte[]](1, 2, 3))) }
            'name' { @(Get-Row -Bytes ([guid]$guid).ToByteArray() -Name 'other') }
        })

        Get-Guid -Row $rows | Should -Be ''
    }
}
