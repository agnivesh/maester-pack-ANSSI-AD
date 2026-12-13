BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Unseen {
        param([string[]] $Reference)
        $state = [PSCustomObject]@{
            Computers         = @([PSCustomObject]@{
                    DistinguishedName = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                    UserAccountControl = 532480; PrimaryGroupId = 516
                })
            DomainControllers = @($Reference | ForEach-Object {
                    [PSCustomObject]@{ ServerReference = $_; IsReadOnly = $false } })
        }
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdUnseenController -State $State -DomainDn 'DC=contoso,DC=com'
        }
    }
}

Describe 'Get-MtAnssiAdUnseenController' {
    It 'returns nothing when the account is there, whatever the case of its name' {
        Get-Unseen -Reference 'cn=dc1,OU=Domain Controllers,DC=contoso,DC=com' |
            Should -BeNullOrEmpty
    }

    It 'names a controller without an account once' {
        $dn = 'CN=DC2,OU=Domain Controllers,DC=contoso,DC=com'

        Get-Unseen -Reference $dn, $dn.ToLower() | Should -Be $dn
    }

    It 'leaves out <Name>' -ForEach @(
        @{ Name = 'a controller of a child domain'; Dn = 'CN=DC2,DC=child,DC=contoso,DC=com' }
        @{ Name = 'an entry that names no account'; Dn = '' }
    ) {
        Get-Unseen -Reference $Dn | Should -BeNullOrEmpty
    }
}
