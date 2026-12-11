BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Select-Member {
        param([AllowNull()] [string[]] $Member)
        $group = @{ 'CN=A,DC=x' = $true; 'CN=B,DC=x' = $true }
        InModuleScope Maester -Parameters @{ Member = $Member; Group = $group } {
            param($Member, $Group)
            @(Select-MtAnssiAdGroupMember -Member $Member -Group $Group)
        }
    }
}

Describe 'Select-MtAnssiAdGroupMember' {
    It 'keeps only the members that are groups of the lookup, in order' {
        Select-Member -Member @('CN=alice,DC=x', 'CN=B,DC=x', 'CN=A,DC=x') |
            Should -Be @('CN=B,DC=x', 'CN=A,DC=x')
    }

    It 'finds a group written in another case' {
        Select-Member -Member @('cn=a,dc=x') | Should -Be @('cn=a,dc=x')
    }

    It 'returns nothing for <Label>' -ForEach @(
        @{ Label = 'no member'; Member = $null }
        @{ Label = 'an empty value'; Member = @('') }
    ) {
        @(Select-Member -Member $Member).Count | Should -Be 0
    }
}
