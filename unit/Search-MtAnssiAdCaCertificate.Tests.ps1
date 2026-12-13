BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Search-Certificate {
        InModuleScope Maester {
            $evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }
            , @(Search-MtAnssiAdCaCertificate -Evidence $evidence `
                    -ConfigurationNamingContext 'CN=Configuration,DC=x')
        }
    }
}

Describe 'Search-MtAnssiAdCaCertificate' {
    It 'finds the CA objects and enrollment services by class, with their certificates' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = 'CN=NTAuthCertificates,CN=Public Key Services,CN=Services,DC=x'
                Attribute         = @{
                    name = @('NTAuthCertificates')
                    cACertificate = @(, [byte[]](0x30, 1, 2)) + @(, [byte[]](0))
                }
            }
        }

        $result = Search-Certificate

        $result.Count | Should -Be 1
        $result[0].Name | Should -BeExactly 'NTAuthCertificates'
        @($result[0].Certificate).Count | Should -Be 1
        $result[0].Unread | Should -Be $false
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'CN=Public Key Services,CN=Services,CN=Configuration,DC=x' -and
            $Filter -eq ('(|(objectClass=certificationAuthority)' +
                '(objectClass=pKIEnrollmentService))') -and
            $BinaryAttribute -contains 'cACertificate'
        }
    }

    It 'marks an object returned without cACertificate as not read' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{ DistinguishedName = 'CN=CA1,DC=x'; Attribute = @{ name = @('CA1') } }
        }

        $result = Search-Certificate

        $result[0].Unread | Should -Be $true
        @($result[0].Certificate).Count | Should -Be 0
    }

    It 'does not mark a store that holds only the placeholder as not read' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = 'CN=CA1,DC=x'
                Attribute         = @{ name = @('CA1'); cACertificate = @(, [byte[]](0)) }
            }
        }

        (Search-Certificate)[0].Unread | Should -Be $false
    }

    It 'lets a failed search throw' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        { Search-Certificate } | Should -Throw 'Server down.'
    }
}
