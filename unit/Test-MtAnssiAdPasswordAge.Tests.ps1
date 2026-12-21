BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.082.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPasswordAge {
        InModuleScope Maester { Test-MtAnssiAdPasswordAge }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-AccountFixture {
        param(
            [string] $Name = 'user',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $DaysAgo = 30
        )
        $set = $null
        if ($null -ne $DaysAgo) { $set = (Get-Date).ToUniversalTime().AddDays(-$DaysAgo) }
        [PSCustomObject]@{
            SamAccountName = $Name
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Enabled        = $Enabled
            PasswordLastSet = $set
            LastLogonDate  = $null
        }
    }

    function New-State {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [AllowNull()] [object[]] $User,
            [AllowNull()] [object[]] $Computer = @(Get-AccountFixture -Name 'FINEPC$'),
            [AllowNull()] [object] $Configuration = @{ DsHeuristics = '' }
        )
        [PSCustomObject]@{
            Users = $User; Computers = $Computer; Configuration = $Configuration
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
        }
    }

    # The accounts that the pack's own search shows with pwdLastSet 0, by name.
    function Use-ZeroAccount {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses the parameter through a script variable.')]
        param([string[]] $Name = @())
        $script:zeroRows = @($Name | ForEach-Object {
                [PSCustomObject]@{
                    DistinguishedName = "CN=$_,CN=Users,DC=contoso,DC=com"
                    Attribute         = @{ pwdLastSet = @('0') } } })
    }
}

Describe 'Test-MtAnssiAdPasswordAge' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtAnssiAdReadContext -ModuleName Maester -MockWith {
            [PSCustomObject]@{ SafeIdentity = 'CONTOSO\\reader'; CredentialNote = ''
                Server = 'dc1.contoso.com'; TlsMode = 'Ldaps' } }
        Use-ZeroAccount
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:zeroRows }
    }

    Context 'List Object mode' {
        It 'is skipped when <Name>, as an account may be hidden' -ForEach @(
            @{ Name = 'the mode is on'; Configuration = @{ DsHeuristics = '001' } }
            @{ Name = 'Maester returned no configuration'; Configuration = $null }
        ) {
            $state = New-State -User @((Get-AccountFixture)) -Configuration $Configuration
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'still fails for an account it finds, and says that more may exist' {
            $state = New-State -User @((Get-AccountFixture -DaysAgo 1200)) `
                -Configuration @{ DsHeuristics = '001' }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'hidden from search results'
            }
        }
    }

    Context 'the read of the pack' {
        It 'names the identity when it searched for pwdLastSet 0 itself' {
            Use-ZeroAccount -Name 'Guest'
            $state = New-State -User @((Get-AccountFixture),
                (Get-AccountFixture -Name 'Guest' -Enabled $false -DaysAgo $null))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'read by the pack as CONTOSO' -and $Result -match 'dc1.contoso.com'
            }
        }

        It 'names no identity of its own when it read nothing itself' {
            $state = New-State -User @(Get-AccountFixture)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'read by the pack'
            }
        }
    }

    Context 'the three year limit' {
        It 'a password set <Days> days ago <Name>' -ForEach @(
            @{ Days = 1200; Name = 'fails'; Expected = $false }
            @{ Days = 1100; Name = 'fails'; Expected = $false }
            @{ Days = 1090; Name = 'passes'; Expected = $true }
            @{ Days = 400; Name = 'passes'; Expected = $true }
        ) {
            $state = New-State -User @(Get-AccountFixture -DaysAgo $Days)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $Expected
        }

        It 'reads only the users, the computers and the configuration' {
            $state = New-State -User @(Get-AccountFixture)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdPasswordAge

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'Configuration'
            }
        }
    }

    Context 'which accounts count' {
        It 'fails for a disabled account with an old password and shows its state' {
            $gone = Get-AccountFixture -Name 'gone' -Enabled $false -DaysAgo 2000
            $state = New-State -User @($gone)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and $Result -match '1 of them disabled' -and
                $Result -match 'User \| gone \| False \|'
            }
        }

        It 'fails for a computer with an old password' {
            $state = New-State -User @(Get-AccountFixture) `
                -Computer @(Get-AccountFixture -Name 'OLDPC$' -DaysAgo 2000)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Computer \| OLDPC\$ \| True \|' -and $Result -notmatch 'FINEPC'
            }
        }

        It 'lists the oldest password first and leaves out the recent ones' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'middle' -DaysAgo 1500
                Get-AccountFixture -Name 'fine'
                Get-AccountFixture -Name 'oldest' -DaysAgo 4000
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdPasswordAge

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 2 account' -and $Result -match '0 of them disabled' -and
                $Result -match '(?s)oldest.*middle' -and $Result -notmatch 'fine'
            }
        }
    }

    Context 'no account with an old password' {
        It 'passes and says so' {
            $state = New-State -User @(Get-AccountFixture -Name 'fine')
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -like 'No user or computer account has a password older than 3 years.*'}
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when a user has no password date (<Enabled>)' -ForEach @(
            @{ Enabled = $true }
            @{ Enabled = $false }
        ) {
            $state = New-State -User @(
                Get-AccountFixture -Name 'unset' -Enabled $Enabled -DaysAgo $null
                Get-AccountFixture -Name 'fine'
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 user and computer accounts could not'
            }
        }

        It 'is skipped when a computer has no password date' {
            $state = New-State -User @(Get-AccountFixture) `
                -Computer @(Get-AccountFixture -Name 'UNSET$' -DaysAgo $null)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $null
        }

        It 'is skipped when the user list holds a null entry' {
            $state = New-State -User @($null, (Get-AccountFixture))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $null
        }

        It 'does not need the enabled state to pass or to report' {
            $state = New-State -User @(Get-AccountFixture -Name 'unknown' -Enabled $null)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $true
        }

        It 'reports an old password whose enabled state was not returned' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'unknown' -Enabled $null -DaysAgo 2000)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and $Result -match 'unknown \|  \|'
            }
        }

        It 'fails and counts the accounts it could not assess when one is found' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'old' -DaysAgo 2000
                Get-AccountFixture -Name 'unset' -DaysAgo $null
            ) -Computer @(Get-AccountFixture -Name 'UNSET$' -DaysAgo $null)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match '2 of 3 user and computer accounts could not be assessed' -and
                $Result -notmatch 'unset' -and $Result -notmatch 'UNSET'
            }
        }
    }

    Context 'pwdLastSet 0, as the Guest account has in a default domain' {
        It 'passes for a domain that looks like a default one, and gives the number' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'Administrator' -DaysAgo 20
                Get-AccountFixture -Name 'Guest' -Enabled $false -DaysAgo $null
                Get-AccountFixture -Name 'krbtgt' -Enabled $false -DaysAgo 20
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Use-ZeroAccount -Name 'Guest'

            Test-MtAnssiAdPasswordAge | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No user or computer account has a password older' -and
                $Result -match '1 account\(s\) have pwdLastSet 0' -and
                $Result -match 'not judged'
            }
        }

        It 'still skips when another account has no date and no pwdLastSet 0' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'Guest' -Enabled $false -DaysAgo $null
                Get-AccountFixture -Name 'hidden' -DaysAgo $null
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Use-ZeroAccount -Name 'Guest'

            Test-MtAnssiAdPasswordAge | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match '^1 account\(s\) have pwdLastSet 0' -and
                $SkippedCustomReason -match '1 of 3 user and computer accounts could not'
            }
        }

        It 'skips, with the error, when the search for pwdLastSet 0 fails' {
            $state = New-State -User @(Get-AccountFixture -Name 'Guest' -DaysAgo $null)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP down' }

            Test-MtAnssiAdPasswordAge | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'LDAP down' -and
                $SkippedCustomReason -match 'reader'
            }
        }

        It 'fails on an old password even when the search for pwdLastSet 0 fails' {
            $state = New-State -User @(
                Get-AccountFixture -Name 'old' -DaysAgo 2000
                Get-AccountFixture -Name 'Guest' -DaysAgo $null
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP down' }

            Test-MtAnssiAdPasswordAge | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and $Result -match 'LDAP down'
            }
        }

        It 'does not search when every account has a date' {
            $state = New-State -User @(Get-AccountFixture -Name 'fine')
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdPasswordAge

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the <Collection> list is empty' -ForEach @(
            @{ Collection = 'Users' }
            @{ Collection = 'Computers' }
        ) {
            $state = New-State -User @(Get-AccountFixture)
            $state.$Collection = @()
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match 'No $Collection'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'is skipped when the <Collection> collection was not returned' -ForEach @(
            @{ Collection = 'Users' }
            @{ Collection = 'Computers' }
        ) {
            $props = [ordered]@{ Users = @(); Computers = @() }
            $props[$Collection] = $null
            $state = [PSCustomObject]$props
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdPasswordAge | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdPasswordAge } | Should -Throw 'LDAP bind failed'
        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = New-State -User @(Get-AccountFixture -Name $evil -DaysAgo 2000)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdPasswordAge

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }
}
