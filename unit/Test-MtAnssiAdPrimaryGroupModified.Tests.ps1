BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.061.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrimaryGroupModified {
        InModuleScope Maester { Test-MtAnssiAdPrimaryGroupModified }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $identity = InModuleScope Maester { Get-MtAnssiAdCurrentIdentity }
    $script:safeIdentity = Get-MtSafeMarkdown $identity
    $script:usersRead = "user accounts were read by the pack as $safeIdentity from " +
    "dc1.contoso.com over Ldaps, the domain controller and TLS mode of Maester's connection."
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # A user row as the pack's own search returns it.
    function Get-UserRow {
        param([string] $Name = 'alice', [object] $Group = 513, [object] $Uac = 512)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Users,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
            Type               = 'User'
        }
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'PC1$',
            [object] $Group = 515,
            [object] $Uac = 4096,
            [object] $Enabled = $true,
            [string] $Domain = 'DC=contoso,DC=com'
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,CN=Computers,$Domain"
            Name               = $Name
            Enabled            = $Enabled
            PrimaryGroupId     = $Group
            UserAccountControl = $Uac
        }
    }

    # The computers come from Maester, the users from the pack's own search.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'User',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer,
            [AllowNull()] [object[]] $User = @(Get-UserRow),
            [AllowNull()] [object[]] $Groups = @(
                [PSCustomObject]@{ Name = 'Domain Admins'; Sid = 'S-1-5-21-1-2-3-512' }
                [PSCustomObject]@{ Name = 'Domain Controllers'; Sid = 'S-1-5-21-1-2-3-516' }
                [PSCustomObject]@{ Name = 'Enterprise Admins'; Sid = 'S-1-5-21-1-2-3-519' }
                [PSCustomObject]@{ Name = 'Custom Group'; Sid = 'S-1-5-21-1-2-3-1104' }
            ),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{
                DomainSID = 'S-1-5-21-1-2-3'
            }
        )
        $state = [PSCustomObject]@{
            Computers        = $Computer
            Configuration    = [PSCustomObject]@{ DsHeuristics = '0000000001' }
            Domain           = $Domain
            Groups           = $Groups
            ProtocolEvidence = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith ({ $User }.GetNewClosure())
    }

    function Use-FailedUserRead {
        param([AllowNull()] [object[]] $Computer)
        Use-Ad -Computer $Computer
        Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith {
            throw 'The LDAP server is unavailable.'
        }
    }
}

Describe 'Test-MtAnssiAdPrimaryGroupModified' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
    }

    Context 'verdict' {
        It 'passes when every computer and user has the default primary group of its type' {
            Use-Ad -Computer @(
                Get-ComputerFixture
                Get-ComputerFixture -Name 'DC1$' -Group 516 -Uac 532480
                Get-ComputerFixture -Name 'RO1$' -Group 521 -Uac 83890176
            ) -User @((Get-UserRow), (Get-UserRow -Name 'Guest' -Group 514 -Uac 66082))

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $true
        }

        It 'fails for a computer whose primary group is Domain Admins' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a user hidden in Domain Admins through its primary group' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(
                Get-UserRow
                Get-UserRow -Name 'eve' -Group 512
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a disabled user' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(Get-UserRow -Group 512 -Uac 514)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a disabled computer' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512 -Enabled $false)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a group ID below 1000' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 999)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a <Label> in a custom group, harmless as it may be' -ForEach @(
            @{ Label = 'computer'; Computer = 1105; User = 513 }
            @{ Label = 'user'; Computer = 515; User = 1105 }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -Group $Computer) `
                -User @(Get-UserRow -Group $User)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'passes for a user in Domain Guests, the default of the Guest account' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(Get-UserRow -Name 'Guest' -Group 514)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $true
        }

        It 'fails for a member server in the Domain Controllers group' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 516 -Uac 4096)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }

        It 'fails for a read-only domain controller in the Domain Controllers group' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 516 -Uac 83890176)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the computers and users and says how the users were read when it passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'a$'; Get-ComputerFixture -Name 'b$')

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $Result.StartsWith('All 3 accounts (2 computer, 1 user) have the default') -and
                $Result.EndsWith("The 1 $usersRead") -and
                $Result -notmatch 'does not collect'
            }
        }

        It 'lists the accounts worst group first, then by name, with their details' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'zed$' -Group 512
                Get-ComputerFixture -Name 'ok$'
                Get-ComputerFixture -Name 'abe$' -Group 519 -Enabled $false
                Get-ComputerFixture -Name 'bob$' -Group 512
                Get-ComputerFixture -Name 'srv$' -Group 516
                Get-ComputerFixture -Name 'cust$' -Group 1105
            ) -User @(
                Get-UserRow
                Get-UserRow -Name 'eve' -Group 512 -Uac 514
                Get-UserRow -Name 'carl' -Group 1104
            )

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text.StartsWith('7 of 9 accounts (6 computer, 3 user) have a primary group') -and
                $text -match [regex]::Escape("The 3 $($usersRead -replace '\\', '')") -and
                $text -match ('(?s)bob\$ \| Computer \| True \| 512 \| Domain Admins \| 515 \|.*' +
                    'eve \| User \| False \| 512 \| Domain Admins \| 513 or 514 \|.*' +
                    'zed\$ \| Computer \| True \| 512 \| Domain Admins \|.*' +
                    'srv\$ \| Computer \| True \| 516 \| Domain Controllers \|.*' +
                    'abe\$ \| Computer \| False \| 519 \| Enterprise Admins \|.*' +
                    'carl \| User \| True \| 1104 \| Custom Group \| 513 or 514 \|.*' +
                    'cust\$ \| Computer \| True \| 1105 \| Unknown \|') -and
                $text -notmatch '\| ok\$ \|' -and $text -notmatch '\| alice \|'
            }
        }

        It 'escapes markdown in the account name' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(
                Get-UserRow -Name '[click](https://evil.example)|x' -Group 512
            )

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }

        It 'shows Unknown for an unmapped group and does not skip when Groups is missing' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'C1$' -Group 1104) -Groups $null

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match ('\| C1\$ \| Computer \| True \| 1104 \| ' +
                    'Unknown \| 515 \|')
            }
        }

        It 'shows the domain of the computer, read from its distinguished name' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'C1$' -Group 512 -Domain 'DC=child,DC=contoso,DC=com'
            )

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| child\.contoso\.com \| C1\$ \|'
            }
        }
    }

    Context 'Maester was given a credential' {
        It 'reads the users as the current identity and says so' {
            Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = '<redacted>' } }
            Use-Ad -Computer @(Get-ComputerFixture)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result.Contains("The 1 $usersRead") -and
                $Result.Contains("Maester's own connection uses the credential it was given") -and
                $Result.Contains("reads as $safeIdentity")
            }
        }
    }

    Context 'data requested' {
        It 'reads the computers and the configuration from Maester, the users with the pack' {
            Use-Ad -Computer @(Get-ComputerFixture)

            $null = Test-MtAnssiAdPrimaryGroupModified

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 2 -and $Categories -contains 'Computers' -and
                $Categories -contains 'Configuration'
            }
            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Evidence.ResolvedServer -eq 'dc1.contoso.com' }
        }

        It 'still reports a finding when the Domain and Groups enrichment <Case>' -ForEach @(
            @{ Case = 'returns no state' }
            @{ Case = 'throws' }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512)
            $case = $Case
            Mock Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Domain'
            } -MockWith ({ if ($case -eq 'throws') { throw 'reconnect failed' } }.GetNewClosure())

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match '\| 512 \| Domain Admins \|'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Computers not returned'
            }
        }

        It 'is skipped, without reading users, when the computers were <Label>' -ForEach @(
            @{ Label = 'not returned'; Computer = $null; Reason = 'Computers not returned' }
            @{ Label = 'empty'; Computer = @(); Reason = '^No Computers returned' }
            @{ Label = 'null entries only'; Computer = @($null); Reason = '^No Computers returned' }
        ) {
            Use-Ad -Computer $Computer

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match $Reason
            }
            Should -Invoke Search-MtAnssiAdLdapUser -ModuleName Maester -Times 0 -Exactly
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdPrimaryGroupModified } | Should -Throw 'LDAP bind failed'
        }
    }

    Context 'users not read' {
        It 'is skipped, with the error, when the users cannot be read and no computer is found' {
            Use-FailedUserRead -Computer @(Get-ComputerFixture)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -eq ('User accounts were not assessed: the pack could not ' +
                    "read them as $safeIdentity. The LDAP server is unavailable.")
            }
        }

        It 'fails on a computer found anyway, and says the users were not assessed' {
            Use-FailedUserRead -Computer @(
                Get-ComputerFixture -Group 512
                Get-ComputerFixture -Name 'b$'
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result.StartsWith('1 of 2 computer accounts have a primary group') -and
                $Result.Contains('User accounts were not assessed: the pack could not read them')
            }
        }

        It 'is skipped when the users read are <Label>: a domain always holds users' -ForEach @(
            @{ Label = 'none'; User = @() }
            @{ Label = 'null entries only'; User = @($null) }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture) -User $User

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^User accounts were not assessed: .* received none\.'
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped, with the count, when nothing is found but <Label>' -ForEach @(
            @{ Label = 'a computer group was not read'; Group = $null; Uac = 4096; User = 513 }
            @{ Label = 'a computer type was not read'; Group = 516; Uac = 0; User = 513 }
            @{ Label = 'a user primary group was not read'; Group = 515; Uac = 4096; User = $null }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'X$' -Group $Group -Uac $Uac) -User @(
                Get-UserRow
                Get-UserRow -Name 'bob' -Group $User
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason.StartsWith('1 of 3 accounts could not be assessed') -and
                $SkippedCustomReason.EndsWith("The 2 $usersRead")
            }
        }

        It 'fails for a user in Domain Admins whose userAccountControl was not read' {
            Use-Ad -Computer @(Get-ComputerFixture) -User @(Get-UserRow -Group 512 -Uac $null)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result.StartsWith('1 of 2 accounts (1 computer, 1 user) have') -and
                ($Result -replace '\\', '') -match `
                    '\| alice \| User \|  \| 512 \| Domain Admins \| 513 or 514 \|' -and
                $Result -notmatch 'could not be assessed'
            }
        }

        It 'fails, with the count, when an account is found anyway' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Group 512
                Get-ComputerFixture -Name 'X$' -Group $null
            )

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result.StartsWith('1 of 3 accounts (2 computer, 1 user) have') -and
                $Result.Contains('1 of 3 accounts could not be assessed')
            }
        }

        It 'fails for a computer of unknown type in a group no computer has' {
            Use-Ad -Computer @(Get-ComputerFixture -Group 512 -Uac 0)

            Test-MtAnssiAdPrimaryGroupModified | Should -Be $false
        }
    }
}
