BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }

    function Search-Security {
        param([hashtable] $Parameter = @{})
        $Parameter['Evidence'] = $script:evidence
        InModuleScope Maester -Parameters @{ Splat = $Parameter } {
            param($Splat)
            , @(Search-MtAnssiAdObjectSecurity @Splat)
        }
    }
}

Describe 'Search-MtAnssiAdObjectSecurity' {
    It 'reads the base object with the owner, group and DACL flags by default' {
        $descriptor = ConvertTo-BinaryDescriptor -Ace @(@{ Type = 0; Sid = 'S-1-5-11'; Flags = 0 })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = 'CN=AdminSDHolder,CN=System,DC=x'
                Attribute         = @{
                    name = @('AdminSDHolder'); objectClass = @('top', 'container')
                    nTSecurityDescriptor = @(, $descriptor)
                }
            }
        }.GetNewClosure()

        $result = Search-Security -Parameter @{ SearchBase = 'CN=AdminSDHolder,CN=System,DC=x' }

        $result.Count | Should -Be 1
        $result[0].Ace[0].Sid | Should -BeExactly 'S-1-5-11'
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'CN=AdminSDHolder,CN=System,DC=x' -and $Scope -eq 'Base' -and
            $Filter -eq '(objectClass=*)' -and $SecurityDescriptorFlags -eq 7 -and
            $BinaryAttribute -contains 'nTSecurityDescriptor' -and
            $Attribute -contains 'name' -and $Attribute -contains 'objectClass' -and
            $Evidence.ResolvedServer -eq 'dc1'
        }
    }

    It 'passes the scope, filter and extra attributes it is given' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        $null = Search-Security -Parameter @{
            SearchBase = 'DC=x'; Scope = 'Subtree'; Filter = '(objectClass=group)'
            Attribute = @('whenCreated')
        }

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Scope -eq 'Subtree' -and $Filter -eq '(objectClass=group)' -and
            $Attribute -contains 'whenCreated'
        }
    }

    It 'returns an object whose descriptor was not returned as not assessed' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=a,DC=x'; Attribute = @{ name = @('a') } }
        }

        $result = Search-Security -Parameter @{ SearchBase = 'CN=a,DC=x' }

        $null -eq $result[0].Ace | Should -Be $true
        $result[0].Problem | Should -Not -BeNullOrEmpty
    }

    It 'lets a failed search throw' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        { Search-Security -Parameter @{ SearchBase = 'CN=a,DC=x' } } | Should -Throw 'Server down.'
    }
}
