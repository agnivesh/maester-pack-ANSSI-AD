BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.077.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedForeignMember {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedForeignMember }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:rootDse = [PSCustomObject]@{
        RootDomainNamingContext = 'DC=contoso,DC=com'
        ConfigurationNamingContext = 'CN=Configuration,DC=contoso,DC=com'
    }
    $script:foreignDn = 'CN=S-1-5-21-5-5-5-1105,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
    $script:childDn = 'CN=bob,CN=Users,DC=child,DC=contoso,DC=com'

    # The cross-references of the domains of the forest: the own domain and a child domain.
    function Use-ForestDomain {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
            Justification = 'The mock uses the parameters through GetNewClosure.')]
        param([string[]] $Sid = @('S-1-5-21-1-2-3', 'S-1-5-21-7-7-7'), [switch] $Fail)
        $rows = [PSCustomObject]@{
            DistinguishedName = 'CN=Partitions,CN=Configuration,DC=contoso,DC=com'
            Reference         = @($Sid | ForEach-Object {
                    [PSCustomObject]@{ DistinguishedName = 'DC=x'; Sid = $_ } })
        }
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'nCName' -and $Filter -like '*crossRef*'
        } -MockWith ({ if ($Fail) { throw 'referral refused' }; $rows }.GetNewClosure())
    }

    # Domain Admins holds alice and the given members, whose SIDs the directory gives.
    function Use-Member {
        param([hashtable] $Sid = @{}, [hashtable] $Extra = @{}, [object[]] $Group)
        $script:outsideSid = $Sid
        $names = @('alice') + @($Sid.Keys)
        $given = @{ Member = @{ 'Domain Admins' = $names }
            Extra = $Extra + @{ RootDSE = $script:rootDse } }
        if ($Group) { $given.Group = $Group }
        Use-PrivilegedAd @given
        Use-ForestDomain
    }
}

Describe 'Test-MtAnssiAdPrivilegedForeignMember' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when every member is an object of the domain' {
            Use-Member

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $true
        }

        It 'fails for a foreign security principal of a domain outside the forest' {
            Use-Member -Sid @{ $script:foreignDn = 'S-1-5-21-5-5-5-1105' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 member\(s\) of the privileged groups come from outside' -and
                $Result -match '\| S-1-5-21-5-5-5-1105 \| Domain Admins \|'
            }
        }

        It 'passes for a member of another domain of the forest' {
            Use-Member -Sid @{ $script:childDn = 'S-1-5-21-7-7-7-1105' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 member\(s\) from other domains of the forest'
            }
        }

        It 'decides by SID, not by the domain in the name' {
            $dn = 'CN=mallory,CN=Users,DC=child,DC=contoso,DC=com'
            Use-Member -Sid @{ $dn = 'S-1-5-21-5-5-5-77' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $false
        }

        It 'is skipped for an object of the domain that Maester did not return' {
            $dn = 'CN=ghost,CN=Users,DC=contoso,DC=com'
            Use-Member -Sid @{ $dn = 'S-1-5-21-1-2-3-4000' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'could not be followed' -and
                $SkippedCustomReason -match 'ghost'
            }
        }
    }

    Context 'members whose origin cannot be settled' {
        It 'is skipped when the SID of a member was not read' {
            Use-Member -Sid @{ $script:foreignDn = '' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 member\(s\) of the privileged groups could not'
            }
        }

        It 'is skipped for a well-known SID, which belongs to no domain' {
            $dn = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
            Use-Member -Sid @{ $dn = 'S-1-5-11' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
        }

        It 'fails beside a member that could not be placed, and counts it' {
            Use-Member -Sid @{ $script:foreignDn = 'S-1-5-21-5-5-5-1105'
                'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com' = 'S-1-5-11' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 member\(s\) of the privileged groups could not'
            }
        }

        It 'is skipped for another domain when the domains of the forest cannot be read' {
            Use-Member -Sid @{ $script:childDn = 'S-1-5-21-7-7-7-1105' }
            Use-ForestDomain -Fail

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
        }

        It 'is skipped for a domain SID when a cross-reference gave no SID' {
            Use-Member -Sid @{ $script:foreignDn = 'S-1-5-21-5-5-5-1105' }
            Use-ForestDomain -Sid @('S-1-5-21-1-2-3', '')

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
        }

        It 'is skipped when the SIDs of the members cannot be read' {
            Use-Member -Sid @{ $script:foreignDn = 'S-1-5-21-5-5-5-1105' }
            Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
                $Attribute -eq 'member'
            } -MockWith { throw 'refused' }

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter { $SkippedCustomReason -match 'refused' }
        }
    }

    Context 'a child domain' {
        It 'passes with the Enterprise Admins of the forest root in Administrators' {
            Use-ChildAd
            Use-ForestDomain -Sid @('S-1-5-21-1-2-3', 'S-1-5-21-7-8-9')

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $true
        }
    }

    Context 'a list that may be incomplete' {
        It 'is skipped when a privileged group was not returned' {
            Use-Member -Group @(Get-FixtureGroup | Where-Object Name -NE 'Account Operators')

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be incomplete'
            }
        }

        It 'fails with the note when a foreign member is found anyway' {
            Use-Member -Sid @{ $script:foreignDn = 'S-1-5-21-5-5-5-1105' } `
                -Group @(Get-FixtureGroup | Where-Object Name -NE 'Account Operators')

            Test-MtAnssiAdPrivilegedForeignMember | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'may be incomplete' }
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }

        It 'is skipped when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPrivilegedForeignMember | Should -BeNullOrEmpty
        }
    }

    Context 'data requested' {
        It 'asks Maester for the domain, accounts, groups, configuration and trusts' {
            Use-Member

            Test-MtAnssiAdPrivilegedForeignMember

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Domain,Users,Computers,Groups,Configuration,Trusts'
            }
        }
    }
}
