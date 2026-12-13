BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainDn = 'DC=x'

    function Get-Gpo {
        param([string] $Id)
        "cn={$Id},cn=policies,cn=system,DC=x"
    }

    function Get-Link {
        param([string] $Id, [int] $Options = 0)
        "[LDAP://$(Get-Gpo -Id $Id);$Options]"
    }

    function Get-ContainerFixture {
        param([string] $Dn, [string] $GpLink = '', [AllowNull()] [object] $GpOptions = $null)
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Attribute         = [ordered]@{ gPLink = $GpLink; gPOptions = $GpOptions }
        }
    }

    function Get-Applied {
        param([string[]] $Name, [object[]] $Container)
        $parameters = @{ Name = $Name; Container = $Container; DomainDn = $script:domainDn }
        InModuleScope Maester -Parameters $parameters {
            param($Name, $Container, $DomainDn)
            Get-MtAnssiAdAppliedGpo -DistinguishedName $Name -Container $Container `
                -DomainDn $DomainDn
        }
    }

    function Format-Result {
        param([object[]] $Row)
        @($Row | ForEach-Object { "$(($_.DistinguishedName -split ',')[0]):$($_.Count)" }) -join ';'
    }
}

Describe 'Get-MtAnssiAdAppliedGpo' {
    It 'applies enabled links of every container up to the domain root' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x' -GpLink (Get-Link -Id 'D')
            Get-ContainerFixture -Dn 'OU=t0,DC=x' `
                -GpLink ((Get-Link -Id 'A') + (Get-Link -Id 'B' -Options 1))
            Get-ContainerFixture -Dn 'OU=adm,OU=t0,DC=x' -GpLink (Get-Link -Id 'C')
        )

        $names = @('CN=alice,OU=adm,OU=t0,DC=x', 'CN=bob,OU=t0,DC=x')
        $result = Get-Applied -Name $names -Container $containers

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={A}:2;cn={D}:2;cn={C}:1'
        $result.Gpo[0].DistinguishedName | Should -BeExactly (Get-Gpo -Id 'A')
    }

    It 'stops non-enforced links above a container that blocks inheritance' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x' `
                -GpLink ((Get-Link -Id 'D') + (Get-Link -Id 'E' -Options 2))
            Get-ContainerFixture -Dn 'OU=t0,DC=x' -GpLink (Get-Link -Id 'A') -GpOptions 1
            Get-ContainerFixture -Dn 'OU=adm,OU=t0,DC=x' -GpLink (Get-Link -Id 'C')
        )

        $result = Get-Applied -Name @('CN=alice,OU=adm,OU=t0,DC=x') -Container $containers

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={A}:1;cn={C}:1;cn={E}:1'
    }

    It 'never applies a disabled link, even enforced' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x' -GpLink (Get-Link -Id 'D' -Options 3)
            Get-ContainerFixture -Dn 'OU=t0,DC=x' -GpOptions 0
        )

        $result = Get-Applied -Name @('CN=alice,OU=t0,DC=x') -Container $containers

        @($result.Gpo).Count | Should -Be 0
    }

    It 'counts a GPO linked twice on a chain once per object' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x' -GpLink (Get-Link -Id 'A')
            Get-ContainerFixture -Dn 'OU=t0,DC=x' `
                -GpLink ('[ldap://CN={A},CN=Policies,CN=System,DC=x;0]')
        )

        Format-Result -Row (Get-Applied -Name @('CN=alice,OU=t0,DC=x') -Container $containers).Gpo |
            Should -Be 'cn={A}:1'
    }

    It 'reads the link of an object right below the domain root' {
        $containers = @(Get-ContainerFixture -Dn 'DC=x' -GpLink (Get-Link -Id 'D'))

        Format-Result -Row (Get-Applied -Name @('CN=alice,DC=x') -Container $containers).Gpo |
            Should -BeExactly 'cn={D}:1'
    }

    It 'reads a link written in lower case' {
        $containers = @(Get-ContainerFixture -Dn 'DC=x' `
            -GpLink '[ldap://cn={L},cn=policies,cn=system,DC=x;0]')

        Format-Result -Row (Get-Applied -Name @('CN=alice,DC=x') -Container $containers).Gpo |
            Should -BeExactly 'cn={L}:1'
    }

    It 'names a container whose gPLink was not read to the end, when the chain uses it' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x' -GpLink ((Get-Link -Id 'D') + '[junk]')
            Get-ContainerFixture -Dn 'OU=t0,DC=x' -GpLink ' '
            Get-ContainerFixture -Dn 'OU=unused,DC=x' -GpLink '[junk]'
        )

        $result = Get-Applied -Name @('CN=a,DC=x', 'CN=b,OU=t0,DC=x') -Container $containers

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={D}:2'
        @($result.UnreadLink) | Should -Be @('DC=x')
    }

    It 'returns a container that was not read, and the GPOs of the complete chains' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x'
            Get-ContainerFixture -Dn 'OU=t1,DC=x' -GpLink (Get-Link -Id 'B'))

        $result = Get-Applied -Container $containers -Name @(
            'CN=alice,OU=t0,DC=x', 'CN=eve,OU=below,OU=t0,DC=x', 'CN=bob,OU=t1,DC=x')

        @($result.MissingContainer | Sort-Object) | Should -Be @(
            'OU=below,OU=t0,DC=x', 'OU=t0,DC=x')
        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={B}:1'
    }

    It 'returns a container that was not found by the identity that read' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x'
            [PSCustomObject]@{ DistinguishedName = 'OU=t0,DC=x'; Attribute = $null }
        )

        (Get-Applied -Name @('CN=alice,OU=t0,DC=x') -Container $containers).MissingContainer |
            Should -Be 'OU=t0,DC=x'
    }

    It 'keeps accounts whose names end with an escaped backslash in their own containers' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x'
            Get-ContainerFixture -Dn 'OU=t0,DC=x' -GpLink (Get-Link -Id 'A')
            Get-ContainerFixture -Dn 'OU=t1,DC=x' -GpLink (Get-Link -Id 'B')
        )

        $result = Get-Applied -Name @('CN=a\\,OU=t0,DC=x', 'CN=b\\,OU=t1,DC=x') `
            -Container $containers

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={A}:1;cn={B}:1'
    }

    It 'counts every account of a container and works the chain out once per container' {
        $containers = @(
            Get-ContainerFixture -Dn 'DC=x'
            Get-ContainerFixture -Dn 'OU=t0,DC=x' -GpLink (Get-Link -Id 'A')
        )
        Mock Get-MtAnssiAdParentContainer -ModuleName Maester -MockWith { 'OU=t0,DC=x' }

        $result = Get-Applied -Name @('CN=a,OU=t0,DC=x', 'CN=b,OU=t0,DC=x', 'CN=c\,d,OU=t0,DC=x') `
            -Container $containers

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={A}:3'
        Should -Invoke Get-MtAnssiAdParentContainer -ModuleName Maester -Times 1 -Exactly
    }

    It 'returns the accounts of other domains as not assessed, and does not count them' {
        $containers = @(Get-ContainerFixture -Dn 'DC=x' -GpLink (Get-Link -Id 'D'))

        $result = Get-Applied -Container $containers -Name @(
            'CN=a,DC=x', 'CN=b,CN=Users,DC=child,DC=x', 'CN=c,DC=other')

        Format-Result -Row $result.Gpo | Should -BeExactly 'cn={D}:1'
        @($result.OutsideAccount) | Should -Be @('CN=b,CN=Users,DC=child,DC=x', 'CN=c,DC=other')
    }

    It 'returns nothing for no object' {
        @((Get-Applied -Name @() -Container @()).Gpo).Count | Should -Be 0
    }
}
