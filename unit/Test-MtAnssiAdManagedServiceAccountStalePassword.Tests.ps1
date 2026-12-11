BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.048.ps1"
    InModuleScope Maester -Parameters @{ Path = $script:testFile; Name = 'Test-MtAnssiAdManagedServiceAccountStalePassword' } {
        param($Path, $Name)
        $text = (Get-Content -LiteralPath $Path -Raw) -replace "function $Name", "function script:$Name"
        Invoke-Expression $text
    }

    function Test-MtAnssiAdManagedServiceAccountStalePassword {
        InModuleScope Maester { Test-MtAnssiAdManagedServiceAccountStalePassword }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    $script:now = [datetime]::SpecifyKind([datetime]'2026-06-01T00:00:00', 'Utc')
    $script:cutoff = $script:now.AddDays(-90)
    $script:gmsa = @('top', 'person', 'organizationalPerson', 'user', 'computer',
        'msDS-GroupManagedServiceAccount')
    $script:msa = @('top', 'person', 'organizationalPerson', 'user', 'computer',
        'msDS-ManagedServiceAccount')
    $script:plain = @('top', 'person', 'organizationalPerson', 'user', 'computer')

    function Get-AccountFixture {
        param(
            [string] $Name = 'gmsa1$',
            [string[]] $Class = $script:gmsa,
            [AllowNull()] [object] $LastSet = $script:now.AddDays(-10),
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $LastLogon = $null,
            [switch] $NoClass
        )
        $account = [ordered]@{
            DistinguishedName = "CN=$Name,DC=contoso,DC=com"
            Name            = $Name
            Enabled         = $Enabled
            PasswordLastSet = $LastSet
            LastLogonDate   = $LastLogon
        }
        if (-not $NoClass) { $account['ObjectClass'] = $Class }
        [PSCustomObject]$account
    }

    function Use-Ad {
        param(
            [AllowNull()] [object[]] $Computer = @(),
            [AllowNull()] [object[]] $ServiceAccount = @()
        )
        $state = [PSCustomObject]@{ Computers = $Computer; ServiceAccounts = $ServiceAccount }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdManagedServiceAccountStalePassword' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        $fixed = $script:now
        Mock Get-Date -ModuleName Maester -MockWith ({ $fixed }.GetNewClosure())
    }

    Context 'verdict' {
        It 'passes when every managed service account changed its password recently' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'g1$')
                (Get-AccountFixture -Name 'm1$' -Class $msa)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }

        It 'fails for a gMSA with an old password' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $now.AddDays(-120))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false
        }

        It 'fails for a standalone MSA with an old password' {
            Use-Ad -Computer @(Get-AccountFixture -Class $msa -LastSet $now.AddDays(-120))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false
        }

        It 'fails for an account without a password date' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $null)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false
        }

        It 'passes for a password set exactly 90 days ago' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $cutoff)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }

        It 'fails for a password set one second before the 90 days' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $cutoff.AddSeconds(-1))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false
        }

        It 'ignores a disabled account' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $now.AddDays(-400) -Enabled $false)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }

        It 'ignores an ordinary computer with an old password' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'PC1$' -Class $plain -LastSet $now.AddDays(-400))
                (Get-AccountFixture -Name 'g1$')
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }
    }

    Context 'result text' {
        It 'says so when the domain has no enabled managed service account' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'PC1$' -Class $plain)
                (Get-AccountFixture -Name 'off$' -Enabled $false)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^No enabled managed service account has a password older' -and
                $Result -match '\(0 checked\)'
            }
        }

        It 'counts the enabled accounts when the test passes' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'g1$')
                (Get-AccountFixture -Name 'm1$' -Class $msa)
                (Get-AccountFixture -Name 'off$' -Enabled $false)
            )

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'older than 90 days \(2 checked\)'
            }
        }

        It 'lists the stale accounts oldest first with type and dates' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'a-gmsa$' -LastSet ([datetime]'2025-12-01') `
                    -LastLogon ([datetime]'2026-05-30'))
                (Get-AccountFixture -Name 'z-msa$' -Class $msa -LastSet ([datetime]'2025-01-02'))
                (Get-AccountFixture -Name 'fresh$')
                (Get-AccountFixture -Name 'm-none$' -LastSet $null)
            )

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^3 of 4 enabled managed service accounts have not changed' -and
                $text -match '\| contoso\.com \|' -and
                $text -match ('(?s)m-none\$ \| gMSA \| Never \| Never \|.*' +
                    'z-msa\$ \| MSA \| 2025-01-02 \| Never \|.*' +
                    'a-gmsa\$ \| gMSA \| 2025-12-01 \| 2026-05-30 \|') -and
                $text -notmatch 'fresh'
            }
        }

        It 'orders accounts with the same date by name' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'b-none$' -LastSet $null)
                (Get-AccountFixture -Name 'a-none$' -LastSet $null)
            )

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '(?s)a-none\$ \|.*b-none\$ \|'
            }
        }

        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-AccountFixture -Name $evil -LastSet $null)

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Computers and ServiceAccounts categories' {
            Use-Ad -Computer @(Get-AccountFixture)

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 2 -and $Categories -contains 'Computers' -and
                $Categories -contains 'ServiceAccounts'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'a computer has no object class property'
                Computer = { Get-AccountFixture -Name 'pc1$' -NoClass } }
            @{ Name = 'a computer has no object class'
                Computer = { Get-AccountFixture -Name 'pc1$' -Class $null } }
            @{ Name = 'the computer list holds a null entry'; Computer = { $null } }
            @{ Name = 'an account has no enabled state'
                Computer = { Get-AccountFixture -Name 'g2$' -Enabled $null } }
        ) {
            Use-Ad -Computer @((& $Computer), (Get-AccountFixture -Name 'g1$'))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 computer accounts could not be assessed'
            }
        }

        It 'is skipped when no computer carries its object classes' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'pc1$' -NoClass)
                (Get-AccountFixture -NoClass)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^2 of 2 computer accounts could not be assessed' -and
                $SkippedCustomReason -match 'objectClass'
            }
        }

        It 'fails for a stale gMSA listed in ServiceAccounts when no computer has object classes' {
            $listed = [PSCustomObject]@{ DistinguishedName = 'CN=old$,DC=contoso,DC=com' }
            Use-Ad -ServiceAccount @($listed) -Computer @(
                (Get-AccountFixture -Name 'old$' -LastSet $now.AddDays(-120) -NoClass)
                (Get-AccountFixture -Name 'pc1$' -NoClass)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 enabled managed service accounts' -and
                $Result -match '1 of 2 computer accounts could not be assessed' -and
                $Result -match 'old\$'
            }
        }

        It 'passes when every computer is classified, through objectClass or ServiceAccounts' {
            $listed = [PSCustomObject]@{ DistinguishedName = 'CN=g1$,DC=contoso,DC=com' }
            Use-Ad -ServiceAccount @($listed) -Computer @(
                (Get-AccountFixture -Name 'g1$' -NoClass)
                (Get-AccountFixture -Name 'pc1$' -Class $script:plain)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }

        It 'fails and counts the accounts it could not assess when a stale one is found' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'old$' -LastSet $now.AddDays(-120))
                (Get-AccountFixture -Name 'unknown$' -Enabled $null -LastSet $now.AddDays(-120))
                (Get-AccountFixture -Name 'pc1$' -NoClass)
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 enabled managed service accounts' -and
                $Result -match '2 of 3 computer accounts could not be assessed' -and
                $Result -notmatch 'unknown'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the ServiceAccounts collection was not returned' {
            Use-Ad -Computer @(Get-AccountFixture) -ServiceAccount $null

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'ServiceAccounts not returned'
            }
        }

        It 'is skipped when the Computers collection was not returned' {
            Use-Ad -Computer $null

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Computers not returned'
            }
        }

        It 'is skipped when there are no computers' {
            Use-Ad -Computer @()

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^No Computers returned by the domain controller'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdManagedServiceAccountStalePassword } | Should -Throw 'LDAP bind failed'

        }
    }
}
