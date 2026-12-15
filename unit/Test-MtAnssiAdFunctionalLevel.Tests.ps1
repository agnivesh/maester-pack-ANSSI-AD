BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.017.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdFunctionalLevel {
        InModuleScope Maester { Test-MtAnssiAdFunctionalLevel }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-StateFixture {
        param($ForestMode, $DomainMode = 'Windows2016Domain')
        [PSCustomObject]@{
            Forest = [PSCustomObject]@{ ForestMode = $ForestMode; Name = 'contoso.com' }
            Domain = [PSCustomObject]@{ DomainMode = $DomainMode }
        }
    }
}

Describe 'Test-MtAnssiAdFunctionalLevel' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    # ANSSI: grade 1 below level 4, grade 3 below level 6, grade 4 below level 7.
    Context 'forest functional level and the severity it gets' {
        It '<Mode> fails' -ForEach @(
            @{ Mode = 'Windows2000Forest' }
            @{ Mode = 'Windows2003InterimForest' }
            @{ Mode = 'Windows2003Forest' }
            @{ Mode = 'Windows2008Forest' }
            @{ Mode = 'Windows2008R2Forest' }
            @{ Mode = 'Windows2012Forest' }
            @{ Mode = 'Windows2012R2Forest' }
        ) {
            $state = Get-StateFixture -ForestMode $Mode
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $false
        }

        It '<Mode> passes' -ForEach @(
            @{ Mode = 'Windows2016Forest' }
            @{ Mode = 'Windows2025Forest' }
            @{ Mode = 8 }
            @{ Mode = 10 }
        ) {
            $state = Get-StateFixture -ForestMode $Mode
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $true
        }

        It 'reports the severity <Expected> to Maester for <Mode>' -ForEach @(
            @{ Mode = 'Windows2000Forest'; Expected = 'Critical' }
            @{ Mode = 'Windows2003InterimForest'; Expected = 'Critical' }
            @{ Mode = 'Windows2003Forest'; Expected = 'Critical' }
            @{ Mode = 'Windows2008Forest'; Expected = 'Critical' }
            @{ Mode = 'Windows2008R2Forest'; Expected = 'Medium' }
            @{ Mode = 'Windows2012Forest'; Expected = 'Medium' }
            @{ Mode = 'Windows2012R2Forest'; Expected = 'Low' }
        ) {
            $state = Get-StateFixture -ForestMode $Mode
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            # The filter runs in the module, so the expected value is written into it as a literal.
            $filter = [scriptblock]::Create("`$Severity -eq '$Expected'")

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'reports the most severe severity when the test passes' {
            $state = Get-StateFixture -ForestMode 'Windows2016Forest'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter { $Severity -eq 'Critical' }
        }

        It 'reads the Forest and Domain categories of the AD state' {
            $state = Get-StateFixture -ForestMode 'Windows2016Forest'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 2 -and $Categories -contains 'Forest' -and
                $Categories -contains 'Domain'
            }
        }
    }

    Context 'result text' {
        It 'names the forest level, its number and the severity in a table' {
            $state = Get-StateFixture -ForestMode 'Windows2008R2Forest' `
                -DomainMode 'Windows2012R2Domain'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'forest functional level is Windows Server 2008 R2 \(level 4\)' -and
                $Result -match 'Forest \| Windows Server 2008 R2 \| 4 \| Medium \|'
            }
        }

        It 'gives the functional level of the domain for information' {
            $state = Get-StateFixture -ForestMode 'Windows2008Forest' `
                -DomainMode 'Windows2012R2Domain'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'domain is Windows Server 2012 R2 \(level 6\)'
            }
        }

        It 'shows the forest root domain in the Domain column' {
            $state = Get-StateFixture -ForestMode 'Windows2008R2Forest'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| contoso\.com \| Forest \| Windows Server 2008 R2 \|'
            }
        }

        It 'fails without the domain sentence when the Domain collection was not returned' {
            $state = [PSCustomObject]@{
                Forest = [PSCustomObject]@{ ForestMode = 'Windows2008Forest'; Name = 'contoso.com' }
                Domain = $null
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'functional level of the domain'
            }
        }

        It 'leaves out the domain sentence when the domain level is unknown' {
            $state = Get-StateFixture -ForestMode 'Windows2008Forest' -DomainMode $null
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'functional level of the domain'
            }
        }

        It 'says Windows Server 2025 for Windows2025Forest' {
            $state = Get-StateFixture -ForestMode 'Windows2025Forest'
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Windows Server 2025 \(level 10\)\.$'
            }
        }

        It 'says Windows Server 2016 or later for an unknown future level' {
            $state = Get-StateFixture -ForestMode 12
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdFunctionalLevel

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Windows Server 2016 or later \(level 12\)\.$'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'the forest mode is missing'; Mode = $null }
            @{ Name = 'the forest mode is not recognized'; Mode = 'WindowsFutureForest' }
        ) {
            $state = Get-StateFixture -ForestMode $Mode
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'forest functional level'
            }
        }

        It 'is skipped when the Forest collection was not returned' {
            $state = [PSCustomObject]@{ Forest = $null; Domain = $null }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdFunctionalLevel | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Forest not returned by the domain controller'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdFunctionalLevel } | Should -Throw 'LDAP bind failed'

        }
    }
}
