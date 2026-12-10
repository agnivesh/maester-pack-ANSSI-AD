BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ControllerFixture {
        param(
            [string] $Name = 'DC1',
            [string] $Type = 'Writable',
            [AllowNull()] [object] $Flags = 532480,
            [switch] $WithEntry,
            [string] $EntryType
        )
        if ($WithEntry -and -not $EntryType) { $EntryType = $Type }
        $entry = $null
        if ($EntryType) {
            $entry = [PSCustomObject]@{ Name = $Name; IsReadOnly = ($EntryType -eq 'ReadOnly') }
        }
        $distinguishedName = "CN=$Name,OU=Domain Controllers,DC=child,DC=contoso,DC=com"
        [PSCustomObject]@{
            Type              = $Type
            DistinguishedName = $distinguishedName
            Computer          = [PSCustomObject]@{
                Name               = $Name
                DistinguishedName  = $distinguishedName
                UserAccountControl = $Flags
            }
            DomainController  = $entry
            EntryType         = if ($EntryType) { $EntryType } else { $null }
        }
    }

    function Get-TypicalReadOnlyFixture {
        param([string] $EntryType)
        Get-ControllerFixture -Name 'RO1' -Type ReadOnly -Flags 83890176 -EntryType $EntryType
    }

    function Find-Problem {
        param([object[]] $Controller)
        InModuleScope Maester -Parameters @{ Controller = $Controller } {
            , @(Get-MtAnssiAdDcInconsistency -Controller $Controller)
        }
    }
}

Describe 'Get-MtAnssiAdDcInconsistency' {
    Context 'writable domain controllers' {
        It 'finds nothing for the typical value 532480 with an entry' {
            $problems = Find-Problem -Controller (Get-ControllerFixture -WithEntry)

            $problems.Count | Should -Be 0
        }

        It 'accepts extra flags on top of the required ones' {
            $flags = 532480 + 0x10000 + 0x200000
            $problems = Find-Problem -Controller (Get-ControllerFixture -Flags $flags -WithEntry)

            $problems.Count | Should -Be 0
        }

        It 'reports <Flag> when it is missing' -ForEach @(
            @{ Flag = 'SERVER_TRUST_ACCOUNT'; Flags = 0x80000 }
            @{ Flag = 'TRUSTED_FOR_DELEGATION'; Flags = 0x2000 }
        ) {
            $problems = Find-Problem -Controller (Get-ControllerFixture -Flags $Flags -WithEntry)

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match "lacks the $Flag flag"
            $problems[0].Name | Should -Be 'DC1'
            $problems[0].Type | Should -Be 'Writable'
        }

        It 'reports a missing domain controller entry' {
            $problems = Find-Problem -Controller (Get-ControllerFixture)

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match 'No domain controller entry .* nTDSDSA'
        }

        It 'reports a read-only entry that points to the writable controller' {
            $problems = Find-Problem -Controller (Get-ControllerFixture -EntryType ReadOnly)

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match 'read-only domain controller entry .* nTDSDSARO'
        }

        It 'reports every problem of one controller' {
            $problems = Find-Problem -Controller (Get-ControllerFixture -Flags 512)

            $problems.Count | Should -Be 3
        }
    }

    Context 'read-only domain controllers' {
        It 'finds nothing for the typical value 83890176 with a read-only entry' {
            $problems = Find-Problem -Controller (Get-TypicalReadOnlyFixture -EntryType ReadOnly)

            $problems.Count | Should -Be 0
        }

        It 'finds nothing for a staged account that has no entry yet' {
            $problems = Find-Problem -Controller (Get-TypicalReadOnlyFixture)

            $problems.Count | Should -Be 0
        }

        It 'reports <Flag> when it is missing' -ForEach @(
            @{ Flag = 'PARTIAL_SECRETS_ACCOUNT'; Flags = 0x1000000 + 0x1000 }
            @{ Flag = 'TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION'; Flags = 0x4000000 + 0x1000 }
            @{ Flag = 'WORKSTATION_TRUST_ACCOUNT'; Flags = 0x4000000 + 0x1000000 }
        ) {
            $controller = Get-ControllerFixture -Type ReadOnly -Flags $Flags -EntryType ReadOnly
            $problems = Find-Problem -Controller $controller

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match "lacks the $Flag flag"
            $problems[0].Type | Should -Be 'ReadOnly'
        }

        It 'reports a writable entry that points to the read-only controller' {
            $problems = Find-Problem -Controller (Get-TypicalReadOnlyFixture -EntryType Writable)

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match 'writable domain controller entry'
        }

        It 'reports only the three read-only flags when userAccountControl has no flag' {
            $controller = Get-ControllerFixture -Type ReadOnly -Flags 65536 -EntryType ReadOnly
            $problems = Find-Problem -Controller $controller

            $problems.Count | Should -Be 3
            $problems | Where-Object { $_.Problem -match 'SERVER_TRUST|TRUSTED_FOR_DELEGATION' } |
                Should -BeNullOrEmpty
        }
    }

    Context 'userAccountControl not read' {
        It 'does not report flags for the value <Label>' -ForEach @(
            @{ Label = 'zero'; Flags = 0 }
            @{ Label = 'null'; Flags = $null }
            @{ Label = 'text'; Flags = 'x' }
        ) {
            $problems = Find-Problem -Controller @(
                Get-ControllerFixture -Flags $Flags -WithEntry
                Get-ControllerFixture -Name 'RO1' -Type ReadOnly -Flags $Flags -EntryType ReadOnly
            )

            $problems.Count | Should -Be 0
        }

        It 'still reports the entry problems' {
            $problems = Find-Problem -Controller (Get-ControllerFixture -Flags $null)

            $problems.Count | Should -Be 1
            $problems[0].Problem | Should -Match 'No domain controller entry'
        }
    }

    Context 'output' {
        It 'reports the problems of several controllers with their distinguished names' {
            $problems = Find-Problem -Controller @(
                Get-ControllerFixture -Name 'DC1' -WithEntry
                Get-ControllerFixture -Name 'DC2' -Flags (0x2000) -WithEntry
                Get-TypicalReadOnlyFixture -EntryType Writable
            )

            $problems.Count | Should -Be 2
            $problems[0].Name | Should -Be 'DC2'
            $problems[0].DistinguishedName |
                Should -Be 'CN=DC2,OU=Domain Controllers,DC=child,DC=contoso,DC=com'
            $problems[1].Name | Should -Be 'RO1'
        }

        It 'returns an empty array without controllers' {
            $problems = InModuleScope Maester {
                , @(Get-MtAnssiAdDcInconsistency -Controller @())
            }

            $problems.Count | Should -Be 0
        }

        It 'accepts a text value for userAccountControl' {
            $controller = Get-ControllerFixture -WithEntry
            $controller.Computer.UserAccountControl = '532480'

            (Find-Problem -Controller $controller).Count | Should -Be 0
        }
    }
}
