BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Parent {
        param([string[]] $Name, [string] $DomainDn = 'DC=contoso,DC=com')
        InModuleScope Maester -Parameters @{ Name = $Name; DomainDn = $DomainDn } {
            param($Name, $DomainDn)
            @(Get-MtAnssiAdParentContainer -DistinguishedName $Name -DomainDn $DomainDn)
        }
    }
}

Describe 'Get-MtAnssiAdParentContainer' {
    It 'returns the containers above an object, nearest first, without the domain root' {
        $result = Get-Parent -Name @('CN=alice,OU=Admins,OU=Tier0,DC=contoso,DC=com')

        $result -join ';' |
            Should -BeExactly 'OU=Admins,OU=Tier0,DC=contoso,DC=com;OU=Tier0,DC=contoso,DC=com'
    }

    It 'returns each container once across objects, in the order first met, whatever the case' {
        $result = Get-Parent -Name @(
            'CN=a,OU=Admins,DC=contoso,DC=com'
            'CN=b,CN=Users,DC=contoso,DC=com'
            'CN=c,ou=admins,DC=contoso,DC=com'
        )

        $result -join ';' |
            Should -BeExactly 'OU=Admins,DC=contoso,DC=com;CN=Users,DC=contoso,DC=com'
    }

    It 'keeps commas escaped in a name' {
        $result = Get-Parent -Name @('CN=Doe\, John,OU=Sales\, East,DC=contoso,DC=com')

        $result -join ';' | Should -BeExactly 'OU=Sales\, East,DC=contoso,DC=com'
    }

    It 'finds the container of a name that ends with an escaped backslash' {
        $result = Get-Parent -Name @('CN=a\\,OU=b\\,OU=c,DC=contoso,DC=com')

        $result -join ';' |
            Should -BeExactly 'OU=b\\,OU=c,DC=contoso,DC=com;OU=c,DC=contoso,DC=com'
    }

    It 'returns nothing for an object right below the root or outside the domain' {
        @(Get-Parent -Name @('CN=x,DC=contoso,DC=com', 'CN=y,OU=z,DC=other,DC=com')).Count |
            Should -Be 0
    }

    It 'returns nothing for an object of a child domain, whose name ends like the root' {
        @(Get-Parent -Name @('CN=x,OU=z,DC=child,DC=contoso,DC=com')).Count | Should -Be 0
    }

    It 'returns nothing for the domain root itself' {
        @(Get-Parent -Name @('DC=contoso,DC=com', 'dc=CONTOSO,DC=com')).Count | Should -Be 0
    }

    It 'matches the domain root without regard to case' {
        (Get-Parent -Name @('CN=a,OU=b,dc=CONTOSO,dc=com')) -join ';' |
            Should -BeExactly 'OU=b,dc=CONTOSO,dc=com'
    }
}
