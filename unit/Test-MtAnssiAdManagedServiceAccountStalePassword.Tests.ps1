BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.048.ps1"
    Import-AnssiPackFile -Path $script:testFile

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

    $script:evidence = [PSCustomObject]@{
        ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # An entry of the pack's own search. A value of $null leaves the attribute out.
    function Get-SearchRow {
        param(
            [string] $Name = 'm1$',
            [string[]] $Class = @('top', 'computer', 'msDS-ManagedServiceAccount'),
            [AllowNull()] [object] $LastSet = $script:now.AddDays(-10),
            [AllowNull()] [object] $Uac = '4096'
        )
        $values = @{ sAMAccountName = @($Name) }
        if ($Class) { $values['objectClass'] = $Class }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        if ($null -ne $LastSet) {
            $values['pwdLastSet'] = @([string]([datetime]$LastSet).ToFileTimeUtc())
        }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Managed Service Accounts,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(
                Get-AccountFixture -Name 'dc1$' -Class $script:plain),
            [AllowNull()] [object[]] $ServiceAccount = @(),
            [object[]] $Row = @(),
            [string] $DsHeuristics = '0',
            [switch] $NoConfiguration,
            [switch] $FailSearch
        )
        $state = [PSCustomObject]@{
            Computers = $Computer; ServiceAccounts = $ServiceAccount
            ProtocolEvidence = $script:evidence
            RootDSE = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            Configuration = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        if ($FailSearch) {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'bind failed' }
        } else {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
        }
    }
}

Describe 'Test-MtAnssiAdManagedServiceAccountStalePassword' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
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
                ($text -split "`n`n")[-1] -notmatch 'fresh'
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
        It 'reads the Computers, ServiceAccounts and Configuration categories' {
            Use-Ad -Computer @(Get-AccountFixture)

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and $Categories -contains 'Computers' -and
                $Categories -contains 'ServiceAccounts' -and $Categories -contains 'Configuration'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when an enabled account has no <Name>' -ForEach @(
            @{ Name = 'enabled state'
                Computer = { Get-AccountFixture -Name 'g2$' -Enabled $null } }
        ) {
            Use-Ad -Computer @((& $Computer), (Get-AccountFixture -Name 'g1$'))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 managed service accounts could not be assessed'
            }
        }

        It 'is skipped for an account of the search whose password date was not read' {
            Use-Ad -Row @(Get-SearchRow -LastSet $null)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'm1\$' -and $SkippedCustomReason -match 'pwdLastSet'
            }
        }

        It 'fails and counts the accounts it could not assess when a stale one is found' {
            Use-Ad -Computer @(
                (Get-AccountFixture -Name 'old$' -LastSet $now.AddDays(-120))
                (Get-AccountFixture -Name 'unknown$' -Enabled $null -LastSet $now.AddDays(-120))
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 enabled managed service accounts' -and
                $Result -match '1 of 2 managed service accounts could not be assessed' -and
                $Result -match 'unknown'
            }
        }
    }

    Context 'the own search of the pack' {
        It 'passes for a domain without any managed service account and says so' {
            Use-Ad -Computer @(Get-AccountFixture -Name 'pc1$' -NoClass)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^No managed service account was found' -and
                $Result -match 'scanner'
            }
        }

        It 'fails for a standalone account that only the search found' {
            Use-Ad -Computer @(Get-AccountFixture -Name 'pc1$' -NoClass) `
                -Row @(Get-SearchRow -LastSet $now.AddDays(-120))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 enabled managed service accounts' -and
                ($Result -replace '\\', '') -match 'm1\$ \| MSA \| 20'
            }
        }

        It 'passes for a recent standalone account that only the search found' {
            Use-Ad -Row @(Get-SearchRow)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '\(1 checked\)' }
        }

        It 'judges a delegated account and one that hides its class' {
            $hidden = Get-SearchRow -Name 'h1$' -Class @() -LastSet $now.AddDays(-130)
            $hidden.Attribute['msDS-ManagedPasswordInterval'] = @('30')
            Use-Ad -Row @(
                (Get-SearchRow -Name 'd1$' -Class @('top', 'computer',
                        'msDS-DelegatedManagedServiceAccount') -LastSet $now.AddDays(-120))
                $hidden
            )

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 of 2 enabled' -and
                ($Result -replace '\\', '') -match 'd1\$ \| dMSA' -and
                ($Result -replace '\\', '') -match 'h1\$ \| Unknown'
            }
        }

        It 'ignores a disabled account of the search' {
            Use-Ad -Row @(Get-SearchRow -Uac 4098 -LastSet $now.AddDays(-300))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true
        }

        It 'reads the password date of the search for a computer that Maester lists' {
            $searchedDate = $now.AddDays(-200)
            $computer = Get-AccountFixture -Name 'm1$' -NoClass
            $computer.DistinguishedName = 'CN=m1$,CN=Managed Service Accounts,DC=contoso,DC=com'
            Use-Ad -Computer @($computer) -Row @(Get-SearchRow -LastSet $searchedDate)

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 enabled' -and
                $Result -match [regex]::Escape($searchedDate.ToString('yyyy-MM-dd'))
            }
        }

        It 'names a gMSA that only one source found' {
            $listed = [PSCustomObject]@{ DistinguishedName = 'CN=only-maester$,DC=contoso,DC=com' }
            Use-Ad -ServiceAccount @($listed) -Computer @(
                Get-AccountFixture -Name 'only-maester$' -NoClass
            ) -Row @(Get-SearchRow -Name 'g7$' -Class @('top', 'computer',
                        'msDS-GroupManagedServiceAccount'))

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match "Only the pack's own search, not Maester, found 1" -and
                $Result -match 'g7' -and
                $Result -match "Only Maester, not the pack's own search, found 1" -and
                $Result -match 'only-maester'
            }
        }

        It 'is skipped when the search fails and nothing is stale' {
            Use-Ad -Computer @(Get-AccountFixture -Name 'g1$') -FailSearch

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'bind failed'
            }
        }

        It 'fails for a stale account of Maester when the search fails, and says so' {
            Use-Ad -Computer @(Get-AccountFixture -LastSet $now.AddDays(-120)) -FailSearch

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match 'bind failed' }
        }

        It 'is skipped when List Object mode is on and nothing is stale' {
            Use-Ad -Row @(Get-SearchRow) -DsHeuristics '001'

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is on'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -Row @(Get-SearchRow) -NoConfiguration

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $null
        }

        It 'passes without the dSHeuristics value that a default domain has, with a note' {
            Use-Ad -Row @(Get-SearchRow) -DsHeuristics ''

            Test-MtAnssiAdManagedServiceAccountStalePassword | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match 'dSHeuristics' }
        }

        It 'states the limits in the passing result' {
            Use-Ad -Row @(Get-SearchRow)

            $null = Test-MtAnssiAdManagedServiceAccountStalePassword

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'contents the identity may not list'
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
