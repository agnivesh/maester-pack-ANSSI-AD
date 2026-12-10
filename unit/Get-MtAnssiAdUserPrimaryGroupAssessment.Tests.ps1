BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-UserRow {
        param([string] $Name = 'alice', [object] $Group = 513, [object] $Uac = 512)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Users,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
        }
    }

    function Get-Assessment {
        param([AllowNull()] [object[]] $User)
        InModuleScope Maester -Parameters @{ User = $User } {
            param($User)
            , @(Get-MtAnssiAdUserPrimaryGroupAssessment -User $User)
        }
    }
}

Describe 'Get-MtAnssiAdUserPrimaryGroupAssessment' {
    Context 'default groups' {
        It 'accepts <Label> (<Group>)' -ForEach @(
            @{ Label = 'Domain Users'; Group = 513 }
            @{ Label = 'Domain Guests, the default of the Guest account'; Group = 514 }
        ) {
            $result = Get-Assessment -User @(Get-UserRow -Group $Group)

            $result[0].Type | Should -Be 'User'
            $result[0].Expected | Should -Be '513 or 514'
            $result[0].Assessed | Should -Be $true
            $result[0].IsDeviation | Should -Be $false
        }
    }

    Context 'modified groups' {
        It 'flags a user whose primary group is <Label> (<Group>)' -ForEach @(
            @{ Label = 'Domain Admins'; Group = 512 }
            @{ Label = 'Domain Computers'; Group = 515 }
            @{ Label = 'Domain Controllers'; Group = 516 }
            @{ Label = 'a custom group'; Group = 1105 }
        ) {
            $result = Get-Assessment -User @(Get-UserRow -Group $Group)

            $result[0].Assessed | Should -Be $true
            $result[0].IsDeviation | Should -Be $true
            $result[0].PrimaryGroupId | Should -Be $Group
        }
    }

    Context 'enabled state' {
        It 'reads the enabled state from ACCOUNTDISABLE: <Uac> gives <Enabled>' -ForEach @(
            @{ Uac = 512; Enabled = $true }
            @{ Uac = 514; Enabled = $false }
        ) {
            $result = Get-Assessment -User @(Get-UserRow -Group 512 -Uac $Uac)

            $result[0].Enabled | Should -Be $Enabled
            $result[0].IsDeviation | Should -Be $true
        }
    }

    Context 'values not read' {
        It 'does not assess a user whose primary group is <Label>' -ForEach @(
            @{ Label = 'null'; Group = $null }
            @{ Label = 'not a number'; Group = 'x' }
        ) {
            $result = Get-Assessment -User @(Get-UserRow -Group $Group)

            $result.Count | Should -Be 1
            $result[0].Assessed | Should -Be $false
            $result[0].IsDeviation | Should -Be $null
            $result[0].PrimaryGroupId | Should -Be $null
        }

        It 'assesses group <Group> with userAccountControl <Label>, enabled unknown' -ForEach @(
            @{ Label = 'null'; Uac = $null; Group = 513; Deviation = $false }
            @{ Label = 'null'; Uac = $null; Group = 512; Deviation = $true }
            @{ Label = '0'; Uac = 0; Group = 512; Deviation = $true }
            @{ Label = 'not a number'; Uac = 'x'; Group = 1105; Deviation = $true }
        ) {
            $result = Get-Assessment -User @(Get-UserRow -Group $Group -Uac $Uac)

            $result[0].Assessed | Should -Be $true
            $result[0].IsDeviation | Should -Be $Deviation
            $result[0].Enabled | Should -Be $null
        }
    }

    Context 'data' {
        It 'returns an empty array for null or empty input' {
            (Get-Assessment -User $null).Count | Should -Be 0
            (Get-Assessment -User @()).Count | Should -Be 0
        }

        It 'skips null entries' {
            (Get-Assessment -User @($null, (Get-UserRow))).Count | Should -Be 1
        }

        It 'returns the name and distinguished name of each user' {
            $result = Get-Assessment -User @(Get-UserRow -Name 'bob')

            $result[0].Name | Should -Be 'bob'
            $result[0].DistinguishedName | Should -Be 'CN=bob,OU=Users,DC=contoso,DC=com'
        }
    }
}
