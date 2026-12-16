BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Use-Ldap {
        param([hashtable] $GpLink)
        $script:gpLinkByDn = $GpLink
        Mock Get-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith {
            foreach ($dn in $DistinguishedName) {
                if ($Attribute -contains 'displayName') {
                    [PSCustomObject]@{
                        DistinguishedName = $dn; Name = ($dn -split ',')[0] -replace '^cn=', ''
                        Ace = @()
                        Attribute = [ordered]@{ displayName = "GPO $(($dn -split ',')[0])" }
                    }
                } else {
                    [PSCustomObject]@{
                        DistinguishedName = $dn; Name = 'c'; Ace = @()
                        Attribute = [ordered]@{
                            gPLink = $script:gpLinkByDn[$dn]; gPOptions = $null
                        }
                    }
                }
            }
        }
    }

    function Get-PrivilegedGpo {
        param([string[]] $Account)
        $evidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
        InModuleScope Maester -Parameters @{ Account = $Account; Evidence = $evidence } {
            param($Account, $Evidence)
            Get-MtAnssiAdPrivilegedGpo -Account $Account -DomainDn 'DC=x' `
                -ProtocolEvidence $Evidence
        }
    }
}

Describe 'Get-MtAnssiAdPrivilegedGpo' {
    It 'reads the containers and the GPOs of the domain that apply, named by display name' {
        Use-Ldap -GpLink @{
            'DC=x'       = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' +
            '[LDAP://cn={F},cn=policies,cn=system,DC=other;0]'
            'OU=t0,DC=x' = '[LDAP://cn={A},cn=policies,cn=system,DC=x;0]'
        }

        $result = Get-PrivilegedGpo -Account @('CN=alice,OU=t0,DC=x')

        @($result.Gpo.DisplayName | Sort-Object) -join ';' |
            Should -BeExactly 'GPO cn={A};GPO cn={D}'
        $result.OutsideGpoCount | Should -Be 1
        Should -Invoke Get-MtAnssiAdObjectSecurity -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            ($DistinguishedName -join ';') -eq 'OU=t0,DC=x;DC=x' -and
            ($Attribute -join ',') -eq 'gPLink,gPOptions' -and
                $ProtocolEvidence.ResolvedServer -eq 'dc1'
        }
        Should -Invoke Get-MtAnssiAdObjectSecurity -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            @($DistinguishedName).Count -eq 2 -and ($Attribute -join ',') -eq 'displayName' -and
            $ProtocolEvidence.ResolvedServer -eq 'dc1'
        }
    }

    It 'lists every container with an enabled link to a GPO once in LinkedAt, and no disabled link' {
        Use-Ldap -GpLink @{
            'DC=x'       = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' +
            '[LDAP://cn={E},cn=policies,cn=system,DC=x;1]'
            'OU=t0,DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]'
            'OU=t1,DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' +
            '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]'
        }

        $result = Get-PrivilegedGpo -Account @('CN=alice,OU=t0,DC=x', 'CN=bob,OU=t1,DC=x')

        @($result.Gpo.DistinguishedName) | Should -Be @('cn={D},cn=policies,cn=system,DC=x')
        @($result.Gpo[0].LinkedAt | Sort-Object) |
            Should -Be @('DC=x', 'OU=t0,DC=x', 'OU=t1,DC=x')
    }

    It 'counts no outside GPO when every GPO is in the domain' {
        Use-Ldap -GpLink @{ 'DC=x' = '[LDAP://cn={D},cn=policies,cn=system,dc=X;0]' }

        $result = Get-PrivilegedGpo -Account @('CN=alice,DC=x')

        $result.OutsideGpoCount | Should -Be 0
        @($result.Gpo).Count | Should -Be 1
    }

    It 'counts a GPO of a child domain as a GPO of another domain' {
        Use-Ldap -GpLink @{
            'DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' +
            '[LDAP://cn={C},cn=policies,cn=system,DC=child,DC=x;0]'
        }

        $result = Get-PrivilegedGpo -Account @('CN=alice,DC=x')

        @($result.Gpo.DisplayName) -join ';' | Should -BeExactly 'GPO cn={D}'
        $result.OutsideGpoCount | Should -Be 1
    }

    It 'does not change the objects that the read returned' {
        $script:readGpo = [PSCustomObject]@{
            DistinguishedName = 'cn={D},cn=policies,cn=system,DC=x'; Name = '{D}'; Ace = @()
            Attribute = [ordered]@{ displayName = 'Default' }
        }
        Use-Ldap -GpLink @{ 'DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' }
        Mock Get-MtAnssiAdObjectSecurity -ModuleName Maester -ParameterFilter {
            $Attribute -contains 'displayName'
        } -MockWith { $script:readGpo }

        $null = Get-PrivilegedGpo -Account @('CN=alice,DC=x')
        $second = Get-PrivilegedGpo -Account @('CN=alice,DC=x')

        $second.Gpo[0].DisplayName | Should -BeExactly 'Default'
        $null -eq $script:readGpo.PSObject.Properties['DisplayName'] | Should -Be $true
    }

    It 'keeps a linked GPO that was not found, with its problem and <Name>' -ForEach @(
        @{ Name = 'no attributes'; Attribute = $null }
        @{ Name = 'no display name'; Attribute = @{} }
    ) {
        $script:readGpo = [PSCustomObject]@{
            DistinguishedName = 'cn={D},cn=policies,cn=system,DC=x'; Name = '{D}'; Ace = $null
            Attribute = $Attribute; Problem = 'Not found by the identity that read.'
        }
        Use-Ldap -GpLink @{ 'DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' }
        Mock Get-MtAnssiAdObjectSecurity -ModuleName Maester -ParameterFilter {
            $Attribute -contains 'displayName'
        } -MockWith { $script:readGpo }

        $result = Get-PrivilegedGpo -Account @('CN=alice,DC=x')

        $result.Gpo[0].DisplayName | Should -BeExactly ''
        $result.Gpo[0].Problem | Should -BeLike 'Not found*'
    }

    It 'reads no container of another domain and returns its accounts as not assessed' {
        Use-Ldap -GpLink @{ 'DC=x' = '[LDAP://cn={D},cn=policies,cn=system,DC=x;0]' }

        $result = Get-PrivilegedGpo -Account @('CN=a,DC=x', 'CN=b,OU=z,DC=child,DC=x')

        @($result.Gpo).Count | Should -Be 1
        @($result.OutsideAccount) | Should -Be @('CN=b,OU=z,DC=child,DC=x')
        Should -Invoke Get-MtAnssiAdObjectSecurity -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter { ($DistinguishedName -join ';') -eq 'DC=x' }
    }

    It 'reads a GPO of the domain that is stored outside CN=Policies' {
        Use-Ldap -GpLink @{ 'DC=x' = '[LDAP://cn={D},ou=gpo,DC=x;0]' }

        $result = Get-PrivilegedGpo -Account @('CN=a,DC=x')

        @($result.Gpo.DistinguishedName) | Should -Be @('cn={D},ou=gpo,DC=x')
        $result.OutsideGpoCount | Should -Be 0
    }

    It 'passes on the containers whose gPLink was not read to the end' {
        Use-Ldap -GpLink @{ 'DC=x' = '[junk]' }

        @((Get-PrivilegedGpo -Account @('CN=a,DC=x')).UnreadLink) | Should -Be @('DC=x')
    }

    It 'returns no GPO when nothing is linked' {
        Use-Ldap -GpLink @{}

        $result = Get-PrivilegedGpo -Account @('CN=alice,DC=x')

        @($result.Gpo).Count | Should -Be 0
        $result.OutsideGpoCount | Should -Be 0
    }

    It 'lets a failed read throw' {
        Mock Get-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'LDAP failed' }

        { Get-PrivilegedGpo -Account @('CN=alice,DC=x') } |
            Should -Throw -ExpectedMessage 'LDAP failed'
    }
}
