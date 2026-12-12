BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-UserFixture {
        param(
            [string] $Name = 'svc1',
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [AllowNull()] [Nullable[bool]] $Trusted = $true
        )
        [PSCustomObject]@{
            DistinguishedName    = "CN=$Name,CN=Users,DC=contoso,DC=com"
            SamAccountName       = $Name
            Enabled              = $Enabled
            TrustedForDelegation = $Trusted
            LastLogonDate        = (Get-Date).ToUniversalTime().AddDays(-3)
        }
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'SRV1',
            [int] $PrimaryGroupId = 515,
            [int] $Uac = 0x81000,
            [AllowNull()] [Nullable[bool]] $Enabled = $true,
            [AllowNull()] [Nullable[bool]] $Trusted = $true
        )
        [PSCustomObject]@{
            DistinguishedName    = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            SamAccountName       = "$Name$"
            OperatingSystem      = 'Windows Server 2022 Standard'
            PrimaryGroupId       = $PrimaryGroupId
            UserAccountControl   = $Uac
            Enabled              = $Enabled
            TrustedForDelegation = $Trusted
            LastLogonDate        = (Get-Date).ToUniversalTime().AddDays(-3)
        }
    }

    function Get-EntryFixture {
        param([string] $Name = 'DC1', [bool] $IsReadOnly = $false)
        [PSCustomObject]@{
            ServerReference = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            IsReadOnly      = $IsReadOnly
        }
    }

    function Find-Account {
        param(
            [AllowNull()] [object[]] $User = @(),
            [AllowNull()] [object[]] $Computer = @(),
            [AllowNull()] [object[]] $Entry = @()
        )
        InModuleScope Maester -Parameters @{ User = $User; Computer = $Computer; Entry = $Entry } {
            , @(Get-MtAnssiAdUnconstrainedAccount -User $User -Computer $Computer `
                    -DomainController $Entry)
        }
    }

    function Get-Finding {
        param([object[]] $Account)
        , @($Account | Where-Object { $_.Assessed -eq $true })
    }
}

Describe 'Get-MtAnssiAdUnconstrainedAccount' {
    Context 'assessed accounts' {
        It 'returns enabled users and computers that are trusted for delegation' {
            $result = Find-Account -User @(Get-UserFixture) -Computer @(Get-ComputerFixture)

            $result.Count | Should -Be 2
            $result[0].Type | Should -Be 'User'
            $result[0].Name | Should -Be 'svc1'
            $result[0].Assessed | Should -Be $true
            $result[0].Enabled | Should -Be $true
            $result[1].Type | Should -Be 'Computer'
            $result[1].Name | Should -Be 'SRV1$'
            $result[1].OperatingSystem | Should -Be 'Windows Server 2022 Standard'
            $result[1].LastLogonDate | Should -BeOfType [datetime]
        }

        It 'returns the distinguished name of each account' {
            $result = Find-Account -User @(Get-UserFixture) -Computer @(Get-ComputerFixture)

            $result[0].DistinguishedName | Should -Be 'CN=svc1,CN=Users,DC=contoso,DC=com'
            $result[1].DistinguishedName | Should -Be 'CN=SRV1,CN=Computers,DC=contoso,DC=com'
        }

        It 'ignores accounts that are not trusted for delegation' {
            $result = Find-Account -User @(Get-UserFixture -Trusted $false) `
                -Computer @(Get-ComputerFixture -Trusted $false)

            $result.Count | Should -Be 0
        }

        It 'returns disabled users and computers that are trusted for delegation' {
            $result = Find-Account -User @(Get-UserFixture -Enabled $false) `
                -Computer @(Get-ComputerFixture -Enabled $false)

            $result.Count | Should -Be 2
            @($result.Assessed) | Should -Be @($true, $true)
            @($result.Enabled) | Should -Be @($false, $false)
        }

        It 'returns an account trusted for delegation whose enabled state was not read' {
            $result = Find-Account -User @(Get-UserFixture -Enabled $null) `
                -Computer @(Get-ComputerFixture -Enabled $null)

            $result.Count | Should -Be 2
            @($result.Assessed) | Should -Be @($true, $true)
            @($result | Where-Object { $null -eq $_.Enabled }).Count | Should -Be 2
        }

        It 'skips null entries' {
            $result = Find-Account -User @($null) -Computer @($null, (Get-ComputerFixture))

            $result.Count | Should -Be 1
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'returns a <Kind> whose <Label> as not assessed' -ForEach @(
            @{ Kind = 'user'; Label = 'delegation is null'; Enabled = $true; Trusted = $null }
            @{ Kind = 'user'; Label = 'states are null'; Enabled = $null; Trusted = $null }
            @{ Kind = 'user'; Label = 'disabled delegation is null'; Enabled = $false
                Trusted = $null }
            @{ Kind = 'computer'; Label = 'delegation is null'; Enabled = $true; Trusted = $null }
            @{ Kind = 'computer'; Label = 'disabled delegation is null'; Enabled = $false
                Trusted = $null }
        ) {
            $result = if ($Kind -eq 'user') {
                Find-Account -User @(Get-UserFixture -Enabled $Enabled -Trusted $Trusted)
            } else {
                Find-Account -Computer @(Get-ComputerFixture -Enabled $Enabled -Trusted $Trusted)
            }

            $result.Count | Should -Be 1
            $result[0].Assessed | Should -Be $false
        }

        It 'does not return an account that is not trusted, whatever its enabled state' {
            $result = Find-Account -User @(Get-UserFixture -Enabled $null -Trusted $false)

            $result.Count | Should -Be 0
        }
    }

    Context 'domain controllers' {
        It 'ignores a writable domain controller that has a writable entry' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac 532480
                Get-ComputerFixture -Name 'SRV1'
            ) -Entry @(Get-EntryFixture -Name 'DC1')

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'SRV1$'
        }

        It 'reports a computer that a writable entry points to without SERVER_TRUST_ACCOUNT' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'ODD'
            ) -Entry @(Get-EntryFixture -Name 'ODD')

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'ODD$'
            $result[0].Assessed | Should -Be $true
        }

        It 'reports a computer with both domain controller flags and a writable entry' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac (0x04000000 + 532480)
            ) -Entry @(Get-EntryFixture -Name 'DC1')

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'DC1$'
        }

        It 'returns a computer with a writable entry and an unread userAccountControl' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac 0 -Enabled $null `
                    -Trusted $null
            ) -Entry @(Get-EntryFixture -Name 'DC1')

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'DC1$'
            $result[0].Assessed | Should -Be $false
        }

        It 'matches the entry and the computer without regard to case' {
            $entry = Get-EntryFixture -Name 'DC1'
            $entry.ServerReference = $entry.ServerReference.ToLowerInvariant()
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac 532480
            ) -Entry @($entry)

            $result.Count | Should -Be 0
        }

        It 'reports a read-only domain controller trusted for delegation' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521 -Uac (83890176 + 0x80000)
            ) -Entry @(Get-EntryFixture -Name 'RO1' -IsReadOnly $true)

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'RO1$'
        }

        It 'reports a computer in the Domain Controllers group that has no entry' {
            $result = Find-Account -Computer @(
                Get-ComputerFixture -Name 'FAKE' -PrimaryGroupId 516 -Uac 532480
            ) -Entry @(Get-EntryFixture -Name 'DC1')

            $result.Count | Should -Be 1
            $result[0].Name | Should -Be 'FAKE$'
        }

        It 'does not exclude every computer without a distinguished name' {
            $controller = Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac 532480
            $controller.DistinguishedName = $null
            $server = Get-ComputerFixture -Name 'SRV1'
            $server.DistinguishedName = $null
            $entry = Get-EntryFixture -Name 'DC1'
            $entry.ServerReference = ''

            $result = Find-Account -Computer @($controller, $server) -Entry @($entry)

            @($result.Name) | Should -Contain 'SRV1$'
        }

        It 'does not exclude a user whose name looks like a controller' {
            $result = Find-Account -User @(Get-UserFixture -Name 'DC1') `
                -Computer @(Get-ComputerFixture -Name 'DC1' -PrimaryGroupId 516 -Uac 532480) `
                -Entry @(Get-EntryFixture -Name 'DC1')

            $result.Count | Should -Be 1
            $result[0].Type | Should -Be 'User'
        }
    }

    It 'returns an empty array without accounts' {
        $result = InModuleScope Maester {
            , @(Get-MtAnssiAdUnconstrainedAccount -User $null -Computer $null `
                    -DomainController $null)
        }

        $result.Count | Should -Be 0
    }
}
