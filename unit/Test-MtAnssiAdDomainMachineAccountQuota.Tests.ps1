BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.075.ps1"
    InModuleScope Maester -Parameters @{ Path = $script:testFile; Name = 'Test-MtAnssiAdDomainMachineAccountQuota' } {
        param($Path, $Name)
        $text = (Get-Content -LiteralPath $Path -Raw) -replace "function $Name", "function script:$Name"
        Invoke-Expression $text
    }

    function Test-MtAnssiAdDomainMachineAccountQuota {
        InModuleScope Maester { Test-MtAnssiAdDomainMachineAccountQuota }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
}

Describe 'Test-MtAnssiAdDomainMachineAccountQuota' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict for the quota' {
        It '<Name>' -ForEach @(
            @{ Name = 'passes when the quota is 0'; Quota = 0; Expected = $true }
            @{ Name = 'fails when the quota is the default of 10'; Quota = 10; Expected = $false }
            @{ Name = 'fails when the quota is 1'; Quota = 1; Expected = $false }
            @{ Name = 'fails when the quota is raised above the default'
                Quota = 500; Expected = $false }
            @{ Name = 'passes when the quota is negative'; Quota = -1; Expected = $true }
            @{ Name = 'passes when the quota 0 is stored as text'; Quota = '0'; Expected = $true }
            @{ Name = 'fails when the quota 10 is stored as text'; Quota = '10'; Expected = $false }
        ) {
            $state = [PSCustomObject]@{
                Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = $Quota }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDomainMachineAccountQuota | Should -Be $Expected
        }

        It 'reads only the Domain category of the AD state' {
            $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = 0 } }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdDomainMachineAccountQuota

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Categories).Count -eq 1 -and $Categories -contains 'Domain' }
        }
    }

    Context 'result text' {
        It 'says authenticated users cannot join computers when the quota is 0' {
            $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = 0 } }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdDomainMachineAccountQuota

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'ms-DS-MachineAccountQuota is 0: authenticated users cannot join'
            }
        }

        It 'gives the actual value and says no computer can be joined when the quota is negative' {
            $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = -5 } }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdDomainMachineAccountQuota

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'MachineAccountQuota is -5: authenticated users cannot join' -and
                $Result -notmatch 'up to'
            }
        }

        It 'shows the quota read as an integer, not the raw text' {
            $state = [PSCustomObject]@{
                Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = ' 7 ' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDomainMachineAccountQuota | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'MachineAccountQuota is 7: any authenticated user can join up to 7 '
            }
        }

        It 'gives the number of computers that can be joined when the quota is not 0' {
            $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = 3 } }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdDomainMachineAccountQuota

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'ms-DS-MachineAccountQuota is 3: any authenticated user' -and
                $Result -match 'can join up to 3 computers'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the Domain collection was not returned' {
            $state = [PSCustomObject]@{ Domain = $null }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDomainMachineAccountQuota | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Domain not returned'
            }
        }

        # An empty value cannot be told apart from an attribute that could not be read, so the
        # default of 10 is not assumed.
        It 'is skipped when the quota is <Name>' -ForEach @(
            @{ Name = 'null'; Quota = $null }
            @{ Name = 'empty text'; Quota = '' }
            @{ Name = 'not a number'; Quota = '[ten](https://evil.example)' }
            @{ Name = 'a list of values'; Quota = @(0, 10) }
        ) {
            $state = [PSCustomObject]@{
                Domain = [PSCustomObject]@{ MsDsMachineAccountQuota = $Quota }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDomainMachineAccountQuota | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'ms-DS-MachineAccountQuota' -and
                $SkippedCustomReason -notmatch 'evil'
            }
        }

        It 'is skipped when the domain object has no quota property' {
            $state = [PSCustomObject]@{ Domain = [PSCustomObject]@{ Name = 'contoso' } }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDomainMachineAccountQuota | Should -Be $null

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdDomainMachineAccountQuota } | Should -Throw 'LDAP bind failed'

        }
    }
}
