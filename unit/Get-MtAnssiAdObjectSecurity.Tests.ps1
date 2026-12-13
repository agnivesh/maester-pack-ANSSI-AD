BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }

    function Get-Security {
        param([string[]] $Name, [string[]] $Attribute = @())
        $parameters = @{ Name = $Name; Attribute = $Attribute; Evidence = $script:evidence }
        InModuleScope Maester -Parameters $parameters {
            param($Name, $Attribute, $Evidence)
            , @(Get-MtAnssiAdObjectSecurity -ProtocolEvidence $Evidence -DistinguishedName $Name `
                    -Attribute $Attribute)
        }
    }
}

Describe 'Get-MtAnssiAdObjectSecurity' {
    It 'reads each object with one base search, in the order given' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                DistinguishedName = $SearchBase
                Attribute         = @{
                    name = @('n'); gPLink = @('[x]')
                    nTSecurityDescriptor = @(, (ConvertTo-BinaryDescriptor))
                }
            }
        }

        $result = Get-Security -Name 'OU=b,DC=x', 'OU=a,DC=x' -Attribute 'gPLink'

        @($result.DistinguishedName) | Should -Be @('OU=b,DC=x', 'OU=a,DC=x')
        $result[0].Attribute['gPLink'] | Should -Be '[x]'
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 2 -Exactly -ParameterFilter {
            $Scope -eq 'Base' -and $SecurityDescriptorFlags -eq 7 -and
            $Attribute -contains 'gPLink' -and $Evidence.ResolvedServer -eq 'dc1'
        }
    }

    It 'returns an object that <Name> as not assessed, and still reads the others' -ForEach @(
        @{ Name = 'the search does not return'; Throw = $false }
        @{ Name = 'answers noSuchObject'; Throw = $true }
    ) {
        $script:throwForMissing = $Throw
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            if ($SearchBase -eq 'OU=gone,DC=x') {
                if ($script:throwForMissing) { throw 'The search ended with NoSuchObject.' }
                return
            }
            [PSCustomObject]@{
                DistinguishedName = $SearchBase
                Attribute         = @{
                    name = @('n'); objectClass = @('top')
                    nTSecurityDescriptor = @(, (ConvertTo-BinaryDescriptor))
                }
            }
        }

        $result = Get-Security -Name 'OU=gone,DC=x', 'OU=a,DC=x'

        @($result.DistinguishedName) | Should -Be @('OU=gone,DC=x', 'OU=a,DC=x')
        $result[0].Name | Should -BeExactly 'OU=gone,DC=x'
        $result[0].Problem | Should -BeLike 'Not found*'
        $null -eq $result[0].Ace | Should -Be $true
        $null -eq $result[0].Attribute | Should -Be $true
        $result[1].Problem | Should -BeNullOrEmpty
    }

    It 'lets any other failure of a search throw' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

        { Get-Security -Name 'OU=a,DC=x' } | Should -Throw 'Server down.'
    }

    It 'returns nothing for no name' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }

        (Get-Security -Name @()).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
    }
}
