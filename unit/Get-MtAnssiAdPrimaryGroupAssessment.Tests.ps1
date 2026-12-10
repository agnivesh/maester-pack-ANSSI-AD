BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:writableDc = 532480
    $script:readOnlyDc = 83890176
    $script:workstation = 4096

    function Get-ComputerFixture {
        param(
            [string] $Name = 'PC1$',
            [object] $Group = 515,
            [object] $Uac = 4096,
            [object] $Enabled = $true
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            Name               = $Name
            Enabled            = $Enabled
            PrimaryGroupId     = $Group
            UserAccountControl = $Uac
        }
    }

    function Get-Assessment {
        param([AllowNull()] [object[]] $Computer)
        InModuleScope Maester -Parameters @{ Computer = $Computer } {
            param($Computer)
            , @(Get-MtAnssiAdPrimaryGroupAssessment -Computer $Computer)
        }
    }
}

Describe 'Get-MtAnssiAdPrimaryGroupAssessment' {
    Context 'computer accounts' {
        It 'accepts Domain Computers for a workstation or server' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 515 -Uac $workstation)

            $result[0].Type | Should -Be 'Computer'
            $result[0].Expected | Should -Be '515'
            $result[0].Assessed | Should -Be $true
            $result[0].IsDeviation | Should -Be $false
        }

        It 'flags a server whose primary group is Domain Controllers' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 516 -Uac $workstation)

            $result[0].IsDeviation | Should -Be $true
        }

        It 'flags a computer in a privileged or a custom group' {
            $result = Get-Assessment -Computer @(
                Get-ComputerFixture -Name 'a$' -Group 512
                Get-ComputerFixture -Name 'b$' -Group 1105
            )

            $result.Count | Should -Be 2
            @($result | Where-Object { $_.IsDeviation -eq $true }).Count | Should -Be 2
        }

        It 'accepts Domain Controllers for a writable domain controller' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 516 -Uac $writableDc)

            $result[0].Type | Should -Be 'DomainController'
            $result[0].Expected | Should -Be '516'
            $result[0].IsDeviation | Should -Be $false
        }

        It 'flags a writable domain controller with <Group>' -ForEach @(
            @{ Group = 512 }
            @{ Group = 515 }
            @{ Group = 521 }
        ) {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group $Group -Uac $writableDc)

            $result[0].IsDeviation | Should -Be $true
        }

        It 'accepts the read-only group for a read-only domain controller' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 521 -Uac $readOnlyDc)

            $result[0].Type | Should -Be 'ReadOnlyDomainController'
            $result[0].Expected | Should -Be '521'
            $result[0].IsDeviation | Should -Be $false
        }

        It 'flags a read-only domain controller with the writable group' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 516 -Uac $readOnlyDc)

            $result[0].IsDeviation | Should -Be $true
        }

        It 'takes PARTIAL_SECRETS_ACCOUNT when both controller flags are set' {
            $result = Get-Assessment -Computer @(
                Get-ComputerFixture -Group 521 -Uac (0x04000000 + $writableDc)
            )

            $result[0].Type | Should -Be 'ReadOnlyDomainController'
            $result[0].IsDeviation | Should -Be $false
        }

        It 'reads a userAccountControl value stored as text' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 516 -Uac '532480')

            $result[0].Type | Should -Be 'DomainController'
            $result[0].IsDeviation | Should -Be $false
        }

        It 'reads a primary group id given as text' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group '515')

            $result[0].PrimaryGroupId | Should -Be 515
            $result[0].IsDeviation | Should -Be $false
        }

        It 'keeps a <Label> computer and reports its state' -ForEach @(
            @{ Label = 'disabled'; Enabled = $false }
            @{ Label = 'enabled state unknown'; Enabled = $null }
        ) {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 512 -Enabled $Enabled)

            $result.Count | Should -Be 1
            $result[0].Enabled | Should -Be $Enabled
            $result[0].IsDeviation | Should -Be $true
        }
    }

    Context 'userAccountControl not read' {
        It 'does not assess a computer in group <Group> when the value is <Label>' -ForEach @(
            @{ Label = 'null'; Uac = $null; Group = 516 }
            @{ Label = '0'; Uac = 0; Group = 516 }
            @{ Label = '0'; Uac = 0; Group = 521 }
            @{ Label = '0'; Uac = 0; Group = 515 }
            @{ Label = 'not a number'; Uac = 'x'; Group = 515 }
        ) {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group $Group -Uac $Uac)

            $result.Count | Should -Be 1
            $result[0].Assessed | Should -Be $false
            $result[0].IsDeviation | Should -Be $null
        }

        It 'flags a group that no computer type has, whatever the type' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group 512 -Uac 0)

            $result[0].Assessed | Should -Be $true
            $result[0].IsDeviation | Should -Be $true
            $result[0].Type | Should -Be 'Unknown'
            $result[0].Expected | Should -Be '515 or 516 or 521'
        }
    }

    Context 'primary group not read' {
        It 'does not assess a computer whose primary group id is <Label>' -ForEach @(
            @{ Label = 'null'; Group = $null }
            @{ Label = 'empty'; Group = '' }
            @{ Label = 'not a number'; Group = 'x' }
        ) {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Group $Group)

            $result.Count | Should -Be 1
            $result[0].Assessed | Should -Be $false
            $result[0].IsDeviation | Should -Be $null
            $result[0].PrimaryGroupId | Should -Be $null
        }
    }

    Context 'data' {
        It 'returns an empty array for null or empty input' {
            (Get-Assessment -Computer $null).Count | Should -Be 0
            (Get-Assessment -Computer @()).Count | Should -Be 0
        }

        It 'skips null entries' {
            $result = Get-Assessment -Computer @($null, (Get-ComputerFixture))

            $result.Count | Should -Be 1
        }

        It 'returns the name and distinguished name of each computer' {
            $result = Get-Assessment -Computer @(Get-ComputerFixture -Name 'c1$')

            $result[0].Name | Should -Be 'c1$'
            $result[0].DistinguishedName | Should -Be 'CN=c1$,CN=Computers,DC=contoso,DC=com'
        }
    }
}
