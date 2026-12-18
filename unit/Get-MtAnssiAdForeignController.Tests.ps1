BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Own {
        [PSCustomObject]@{ DistinguishedName = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com' }
    }

    function Get-Entry {
        param(
            [string] $Name = 'DC2',
            [AllowEmptyString()] [string] $DnsHostName = 'dc2.child.contoso.com',
            [AllowEmptyString()] [string] $Reference =
            'CN=DC2,OU=Domain Controllers,DC=child,DC=contoso,DC=com'
        )
        [PSCustomObject]@{ Name = $Name; DnsHostName = $DnsHostName; ServerReference = $Reference }
    }

    function Find-Foreign {
        param([object[]] $Entry, [object[]] $Computer = @())
        InModuleScope Maester -Parameters @{ Entry = $Entry; Computer = $Computer } {
            param($Entry, $Computer)
            Get-MtAnssiAdForeignController -Computer $Computer -Controller @(
                [PSCustomObject]@{
                    DistinguishedName = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com' }
            ) -DomainController $Entry
        }
    }
}

Describe 'Get-MtAnssiAdForeignController' {
    It 'leaves out the entry of a controller that has a computer account here' {
        $entry = Get-Entry -Name 'DC1' -DnsHostName 'dc1.contoso.com' `
            -Reference (Get-Own).DistinguishedName

        $result = Find-Foreign -Entry @($entry)

        $result.Host.Count | Should -Be 0
        $result.Foreign | Should -Be 0
    }

    It 'names an entry of another domain by DNS name and short name, with its domain' {
        $result = Find-Foreign -Entry @(Get-Entry)

        $result.Host['DC2.CHILD.CONTOSO.COM'] |
            Should -Be 'domain controller of another domain: child.contoso.com'
        $result.Host['dc2'] | Should -Be $result.Host['dc2.child.contoso.com']
        $result.Other | Should -Be 1
    }

    It 'drops a trailing dot of the host name' {
        $result = Find-Foreign -Entry @(Get-Entry -DnsHostName 'dc2.child.contoso.com.')

        $result.Host.ContainsKey('dc2.child.contoso.com') | Should -BeTrue
    }

    It 'counts an entry without a host name as unmatched and keeps its short name' {
        $result = Find-Foreign -Entry @(Get-Entry -DnsHostName '')

        $result.Unmatched | Should -Be 1
        $result.Foreign | Should -Be 0
        $result.Host.ContainsKey('DC2') | Should -BeTrue
    }

    It 'names an entry without a server reference as of an unknown domain' {
        $result = Find-Foreign -Entry @(Get-Entry -Reference '')

        $result.Host['dc2.child.contoso.com'] | Should -Be 'domain controller of an unknown domain'
        $result.Other | Should -Be 1
    }

    It 'names an entry of this domain whose computer account was not returned' {
        $entry = Get-Entry -Name 'DC3' -DnsHostName 'dc3.contoso.com' `
            -Reference 'CN=DC3,OU=Domain Controllers,DC=contoso,DC=com'

        $result = Find-Foreign -Entry @($entry)

        $result.Host['dc3.contoso.com'] | Should -Match 'this domain, computer account not returned'
        $result.Other | Should -Be 0
    }

    It 'leaves out the short name that a computer of this domain has' {
        $computer = [PSCustomObject]@{ Name = 'dc2'; SamAccountName = 'DC2$' }

        $result = Find-Foreign -Entry @(Get-Entry) -Computer @($computer)

        $result.Host.ContainsKey('DC2') | Should -BeFalse
        $result.Host.ContainsKey('dc2.child.contoso.com') | Should -BeTrue
    }

    It 'takes the first label of the host name as the short name of an entry without a name' {
        $result = Find-Foreign -Entry @(Get-Entry -Name '')

        $result.Host.ContainsKey('dc2') | Should -BeTrue
    }

    It 'names every domain that shares a short name, whatever the order' -ForEach @(
        @{ Order = @('b', 'c') }, @{ Order = @('c', 'b') }
    ) {
        $entries = foreach ($letter in $Order) {
            Get-Entry -DnsHostName "dc2.$letter.contoso.com" -Reference (
                "CN=DC2,OU=Domain Controllers,DC=$letter,DC=contoso,DC=com")
        }

        $result = Find-Foreign -Entry @($entries)

        $result.Host['dc2'] | Should -Match 'b\.contoso\.com, c\.contoso\.com'
        $result.Host['dc2.b.contoso.com'] | Should -Match 'another domain: b\.contoso\.com$'
    }

    It 'returns nothing for no entries' {
        $result = Find-Foreign -Entry @()

        $result.Host.Count | Should -Be 0
        $result.Unmatched | Should -Be 0
    }
}

Describe 'Format-MtAnssiAdDelegationTarget' {
    It 'adds the label to the targets that have one and joins the others as they are' {
        $text = InModuleScope Maester {
            $account = [PSCustomObject]@{
                Target      = @('ldap/dc2.child.contoso.com', 'krbtgt/CONTOSO.COM')
                TargetLabel = @{ 'ldap/dc2.child.contoso.com' = 'domain controller of x' }
            }
            Format-MtAnssiAdDelegationTarget -Account $account
        }

        $text | Should -Be 'ldap/dc2.child.contoso.com (domain controller of x), krbtgt/CONTOSO.COM'
    }

    It 'works for an account without labels' {
        $text = InModuleScope Maester {
            Format-MtAnssiAdDelegationTarget -Account ([PSCustomObject]@{ Target = @('a/b') })
        }

        $text | Should -Be 'a/b'
    }
}

Describe 'Get-MtAnssiAdGuidControllerTarget' {
    It 'returns the targets in GUID form that no controller account holds' -ForEach @(
        @{ Spn = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com'; Count = 1 }
        @{ Spn = 'e3514235-4b06-11d1-ab04-00c04fc2dcd2/7A1F3C2E-0B4D-4E5F-9A8B-1C2D3E4F5A6B/x'
            Count = 1 }
        @{ Spn = 'cifs/dc2.child.contoso.com'; Count = 0 }
        @{ Spn = 'ldap/not-a-guid._msdcs.contoso.com'; Count = 0 }
    ) {
        $found = InModuleScope Maester -Parameters @{ Spn = $Spn } {
            param($Spn)
            $row = [PSCustomObject]@{ Attribute = @{ 'msDS-AllowedToDelegateTo' = @($Spn) } }
            , @(Get-MtAnssiAdGuidControllerTarget -Row @($row) -ControllerSpn @{ 'x/y' = $true })
        }

        $found.Count | Should -Be $Count
    }

    It 'leaves out a target whose GUID a controller account holds: <Spn>' -ForEach @(
        @{ Spn = 'ldap/7A1F3C2E-0B4D-4E5F-9A8B-1C2D3E4F5A6B._msdcs.contoso.com.' }
        @{ Spn = 'E3514235-4B06-11D1-AB04-00C04FC2DCD2/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b' }
    ) {
        $found = InModuleScope Maester -Parameters @{ Spn = $Spn } {
            param($Spn)
            $row = [PSCustomObject]@{ Attribute = @{ 'msDS-AllowedToDelegateTo' = @($Spn) } }
            $held = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com'
            , @(Get-MtAnssiAdGuidControllerTarget -Row @($row) -ControllerSpn @{ $held = $true })
        }

        $found.Count | Should -Be 0
    }

    It 'leaves out a target that a controller account holds, whatever its case' {
        $spn = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com'
        $found = InModuleScope Maester -Parameters @{ Spn = $spn } {
            param($Spn)
            $row = [PSCustomObject]@{ Attribute = @{ 'msDS-AllowedToDelegateTo' = @($Spn) } }
            , @(Get-MtAnssiAdGuidControllerTarget -Row @($row) `
                    -ControllerSpn @{ $Spn.ToUpperInvariant() = $true })
        }

        $found.Count | Should -Be 0
    }
}
