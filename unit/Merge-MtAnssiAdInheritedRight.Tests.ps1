BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Right {
        param([string] $Dn, [string] $Sid = 'S-1-5-21-1-2-3-1500',
            [string] $Control = 'CreateAnyChild', [bool] $Inherited)
        [PSCustomObject]@{
            DistinguishedName = $Dn; Name = 'x'; DisplayName = ''; Sid = $Sid
            Control = $Control; Level = 2; IsInherited = $Inherited
        }
    }

    function Merge-Right {
        param([object[]] $Row)
        InModuleScope Maester -Parameters @{ Row = $Row } {
            param($Row)
            Merge-MtAnssiAdInheritedRight -Row $Row
        }
    }
}

Describe 'Merge-MtAnssiAdInheritedRight' {
    It 'keeps the entry where it is set, with the number of objects that inherit it' {
        $rows = @(Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true
            Get-Right -Dn 'OU=B,OU=A,DC=contoso,DC=com' -Inherited $true
            Get-Right -Dn 'OU=C,DC=contoso,DC=com' -Inherited $true)

        $merged = @(Merge-Right -Row $rows)

        $merged.Count | Should -Be 1
        $merged[0].DistinguishedName | Should -Be 'DC=contoso,DC=com'
        $merged[0].DisplayName | Should -Be 'inherited by 3 objects below'
    }

    It 'counts an object for the closest place where the entry is set' {
        $rows = @(Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'OU=A,DC=contoso,DC=com'
            Get-Right -Dn 'OU=B,OU=A,DC=contoso,DC=com' -Inherited $true)

        $merged = @(Merge-Right -Row $rows)

        $merged.Count | Should -Be 2
        ($merged | Where-Object DistinguishedName -EQ 'OU=A,DC=contoso,DC=com').DisplayName |
            Should -Be 'inherited by 1 object below'
        ($merged | Where-Object DistinguishedName -EQ 'DC=contoso,DC=com').DisplayName |
            Should -BeNullOrEmpty
    }

    It 'does not join another trustee or another right' {
        $rows = @(Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true -Sid 'S-1-5-21-1-2-3-1600'
            Get-Right -Dn 'OU=B,DC=contoso,DC=com' -Inherited $true -Control 'WriteDacl')

        @(Merge-Right -Row $rows).Count | Should -Be 3
    }

    It 'keeps an inherited entry whose place of origin is not among the rows' {
        $merged = @(Merge-Right -Row @(Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true))

        $merged.Count | Should -Be 1
        $merged[0].DisplayName | Should -BeNullOrEmpty
    }

    It 'does not match a name that only ends the same way' {
        $rows = @(Get-Right -Dn 'OU=A,DC=contoso,DC=com'
            Get-Right -Dn 'OU=XA,DC=contoso,DC=com' -Inherited $true)

        @(Merge-Right -Row $rows).Count | Should -Be 2
    }

    It 'returns a name that holds only an escaped comma unchanged, and ends' {
        $merged = @(Merge-Right -Row @(Get-Right -Dn 'CN=a\,b' -Inherited $true))

        $merged.Count | Should -Be 1
        $merged[0].DisplayName | Should -BeNullOrEmpty
    }

    It 'gives one row for two entries of one trustee and right on an object' {
        $rows = @(Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true)

        $merged = @(Merge-Right -Row $rows)

        $merged.Count | Should -Be 1
        $merged[0].DisplayName | Should -Be 'inherited by 1 object below'
    }

    It 'counts an object once when it holds two inherited entries of the right' {
        $rows = @(Get-Right -Dn 'DC=contoso,DC=com'
            Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true
            Get-Right -Dn 'OU=A,DC=contoso,DC=com' -Inherited $true
            Get-Right -Dn 'ou=a,DC=contoso,DC=com' -Inherited $true)

        $merged = @(Merge-Right -Row $rows)

        $merged.Count | Should -Be 1
        $merged[0].DisplayName | Should -Be 'inherited by 1 object below'
    }

    It 'returns nothing for no rows' {
        @(Merge-Right -Row @()).Count | Should -Be 0
    }
}
