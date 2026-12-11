BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-DomainSid {
        param([AllowNull()] [object] $Domain)
        InModuleScope Maester -Parameters @{ Domain = $Domain } {
            param($Domain)
            Get-MtAnssiAdDomainSid -Domain $Domain
        }
    }

    $script:sid = 'S-1-5-21-3623811015-3361044348-30300820'
    $script:sidBytes = [byte[]]@(1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xC7, 0xF7, 0xFE, 0xD7,
        0x7C, 0x77, 0x55, 0xC8, 0x94, 0x5A, 0xCE, 0x01)
}

Describe 'Get-MtAnssiAdDomainSid' {
    It 'reads the SID of the domain from <Name>' -ForEach @(
        @{ Name = 'an object with a Value, as Maester gives it off Windows'; Kind = 'value' }
        @{ Name = 'a string'; Kind = 'string' }
        @{ Name = 'the raw bytes Maester keeps when it cannot decode them'; Kind = 'bytes' }
    ) {
        $value = switch ($Kind) {
            'value' { [PSCustomObject]@{ Value = $script:sid } }
            'string' { $script:sid }
            'bytes' { , $script:sidBytes }
        }

        Get-DomainSid -Domain ([PSCustomObject]@{ DomainSID = $value }) |
            Should -BeExactly $script:sid
    }

    It 'returns null for <Name>' -ForEach @(
        @{ Name = 'no domain'; Domain = $null }
        @{ Name = 'a domain without a SID'; Domain = [PSCustomObject]@{ DomainSID = $null } }
        @{ Name = 'an empty SID'; Domain = [PSCustomObject]@{ DomainSID = '' } }
        @{ Name = 'a built-in SID'; Domain = [PSCustomObject]@{ DomainSID = 'S-1-5-32' } }
        @{ Name = 'the SID of an account'
            Domain = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3-500' } }
        @{ Name = 'a SID with two parts after 21'
            Domain = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2' } }
        @{ Name = 'text'; Domain = [PSCustomObject]@{ DomainSID = 'contoso' } }
        @{ Name = 'bytes that are not a SID'
            Domain = [PSCustomObject]@{ DomainSID = [byte[]]@(1, 2, 3) } }
        @{ Name = 'an object whose Value is empty'
            Domain = [PSCustomObject]@{ DomainSID = [PSCustomObject]@{ Value = $null } } }
    ) {
        Get-DomainSid -Domain $Domain | Should -BeNullOrEmpty
    }
}
