BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ComputerFixture {
        param(
            [string] $Name = 'DC1',
            [AllowNull()] [object] $Uac = 532480,
            [AllowNull()] [object] $Group = 516
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
        }
    }

    function Get-EntryFixture {
        param([string] $Name = 'DC1', [AllowNull()] [object] $IsReadOnly = $false)
        [PSCustomObject]@{
            Name            = $Name
            ServerReference = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            IsReadOnly      = $IsReadOnly
        }
    }

    function Find-Controller {
        param([AllowNull()] [object[]] $Computer, [AllowNull()] [object[]] $Entry = @())
        InModuleScope Maester -Parameters @{ Computer = $Computer; Entry = $Entry } {
            , @(Get-MtAnssiAdDomainController -Computer $Computer -DomainController $Entry)
        }
    }
}

Describe 'Get-MtAnssiAdDomainController' {
    It 'finds writable and read-only controllers by primary group and ignores other computers' {
        $result = InModuleScope Maester {
            $computers = @(
                [PSCustomObject]@{ DistinguishedName = 'CN=DC1,OU=DC'; PrimaryGroupId = 516 }
                [PSCustomObject]@{ DistinguishedName = 'CN=RO1,OU=DC'; PrimaryGroupId = 521 }
                [PSCustomObject]@{ DistinguishedName = 'CN=PC1,CN=Computers'; PrimaryGroupId = 515 }
            )
            Get-MtAnssiAdDomainController -Computer $computers -DomainController @()
        }

        @($result).Count | Should -Be 2
        $result[0].Type | Should -Be 'Writable'
        $result[0].Computer.DistinguishedName | Should -Be 'CN=DC1,OU=DC'
        $result[1].Type | Should -Be 'ReadOnly'
    }

    It 'finds a controller through the server reference of a controller entry' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = 'CN=odd,CN=Computers'
                    PrimaryGroupId = 515 })
            $entries = @([PSCustomObject]@{ Name = 'odd'; ServerReference = 'CN=odd,CN=Computers' })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries
        }

        @($result).Count | Should -Be 1
        $result[0].Type | Should -Be 'Writable'
        $result[0].DomainController.Name | Should -Be 'odd'
    }

    It 'matches the server reference without regard to case' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = 'CN=DC1,OU=Domain Controllers'
                    PrimaryGroupId = 516 })
            $entries = @([PSCustomObject]@{ ServerReference = 'cn=dc1,ou=domain controllers' })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries
        }

        $result[0].DomainController | Should -Not -BeNullOrEmpty
    }

    It 'leaves the controller entry empty when none points to the computer' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = 'CN=DC1'; PrimaryGroupId = 516 })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController @()
        }

        $result[0].DomainController | Should -BeNullOrEmpty
    }

    It 'takes the type of the entry before the primary group' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = 'CN=RO1'; PrimaryGroupId = 521 })
            $entries = @([PSCustomObject]@{ ServerReference = 'CN=RO1'; IsReadOnly = $false })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries
        }

        $result[0].Type | Should -Be 'Writable'
        $result[0].EntryType | Should -Be 'Writable'
    }

    It 'ignores controller entries without a server reference' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = ''; PrimaryGroupId = 515 })
            $entries = @([PSCustomObject]@{ ServerReference = '' })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries
        }

        @($result).Count | Should -Be 0
    }

    It 'returns an empty array for missing or empty input' {
        $result = InModuleScope Maester {
            , @(Get-MtAnssiAdDomainController -Computer $null -DomainController $null)
        }

        $result.Count | Should -Be 0
    }

    It 'accepts a primary group identifier stored as text' {
        $result = InModuleScope Maester {
            $computers = @([PSCustomObject]@{ DistinguishedName = 'CN=DC1'
                    PrimaryGroupId = '516' })
            Get-MtAnssiAdDomainController -Computer $computers -DomainController @()
        }

        @($result).Count | Should -Be 1
    }

    Context 'userAccountControl' {
        It 'finds a computer with SERVER_TRUST_ACCOUNT but the Domain Computers group' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac (0x2000) -Group 515)

            $result.Count | Should -Be 1
            $result[0].Type | Should -Be 'Writable'
            $result[0].EntryType | Should -Be $null
        }

        It 'finds a computer with PARTIAL_SECRETS_ACCOUNT but the Domain Computers group' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 83890176 -Group 515)

            $result.Count | Should -Be 1
            $result[0].Type | Should -Be 'ReadOnly'
        }

        It 'takes PARTIAL_SECRETS_ACCOUNT before a writable entry' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 83890176 -Group 516) `
                -Entry @(Get-EntryFixture -IsReadOnly $false)

            $result[0].Type | Should -Be 'ReadOnly'
            $result[0].EntryType | Should -Be 'Writable'
        }

        It 'takes SERVER_TRUST_ACCOUNT before the read-only group' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 532480 -Group 521)

            $result[0].Type | Should -Be 'Writable'
        }

        It 'takes PARTIAL_SECRETS_ACCOUNT when both controller flags are set' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 67117056 -Group 515)

            $result[0].Type | Should -Be 'ReadOnly'
        }

        It 'falls back on the primary group for a workstation account type' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 4096 -Group 516)

            $result[0].Type | Should -Be 'Writable'
        }

        It 'reads a userAccountControl value stored as text' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac '8192' -Group 515)

            $result.Count | Should -Be 1
        }

        It 'does not read a userAccountControl of <Label> as a cleared value' -ForEach @(
            @{ Label = 'zero'; Uac = 0 }
            @{ Label = 'null'; Uac = $null }
        ) {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac $Uac -Group 521)

            $result[0].Type | Should -Be 'ReadOnly'
        }

        It 'does not return a computer with an unknown userAccountControl and no other sign' {
            $result = Find-Controller -Computer @(
                Get-ComputerFixture -Uac 0 -Group 515
                Get-ComputerFixture -Name 'PC2' -Uac $null -Group $null
            )

            $result.Count | Should -Be 0
        }
    }

    Context 'controller entries' {
        It 'reads a read-only entry as a read-only domain controller' {
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 0 -Group 515) `
                -Entry @(Get-EntryFixture -IsReadOnly $true)

            $result[0].Type | Should -Be 'ReadOnly'
            $result[0].EntryType | Should -Be 'ReadOnly'
        }

        It 'reads an entry without a read-only state as writable' {
            $entry = [PSCustomObject]@{
                ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
            }
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 0 -Group $null) `
                -Entry @($entry)

            $result[0].Type | Should -Be 'Writable'
            $result[0].EntryType | Should -Be 'Writable'
        }

        It 'returns nothing for an entry of another domain' {
            $entry = Get-EntryFixture
            $entry.ServerReference = 'CN=DC9,OU=Domain Controllers,DC=child,DC=contoso,DC=com'
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 4096 -Group 515) `
                -Entry @($entry)

            $result.Count | Should -Be 0
        }

        It 'ignores an entry whose server reference is null, and a null entry' {
            $entry = Get-EntryFixture
            $entry.ServerReference = $null
            $result = Find-Controller -Computer @(Get-ComputerFixture -Uac 4096 -Group 515) `
                -Entry @($entry, $null)

            $result.Count | Should -Be 0
        }
    }

    Context 'output' {
        It 'returns the distinguished name of the computer account' {
            $result = Find-Controller -Computer @(Get-ComputerFixture)

            $result[0].DistinguishedName |
                Should -Be 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
        }

        It 'skips a null computer and does not match a computer without a name to an entry' {
            $computer = Get-ComputerFixture -Uac 4096 -Group 515
            $computer.DistinguishedName = $null
            $entry = Get-EntryFixture
            $entry.ServerReference = ''
            $result = Find-Controller -Computer @($computer, $null) -Entry @($entry)

            $result.Count | Should -Be 0
        }
    }
}
