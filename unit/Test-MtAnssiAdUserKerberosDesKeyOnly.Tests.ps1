BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.043.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdUserKerberosDesKeyOnly {
        InModuleScope Maester { Test-MtAnssiAdUserKerberosDesKeyOnly }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-UserFixture {
        param(
            [string] $Name = 'user',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $DesOnly = $false,
            [AllowNull()] [Nullable[int]] $PasswordDaysAgo = 30,
            [string] $DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com",
            [string] $Sid = "S-1-5-21-1-2-3-$([Math]::Abs($Name.GetHashCode()) % 9000 + 1000)"
        )
        $passwordLastSet = $null
        if ($null -ne $PasswordDaysAgo) {
            $passwordLastSet = (Get-Date).ToUniversalTime().AddDays(-$PasswordDaysAgo)
        }
        [PSCustomObject]@{
            SamAccountName    = $Name
            DistinguishedName = $DistinguishedName
            Sid               = $Sid
            Enabled           = $Enabled
            UseDESKeyOnly     = $DesOnly
            PasswordLastSet   = $passwordLastSet
            LastLogonDate     = $null
        }
    }

    function Get-ComputerFixture {
        # 4096 = WORKSTATION_TRUST_ACCOUNT; 2101248 adds USE_DES_KEY_ONLY (0x200000).
        param(
            [string] $Name = 'PC1$',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $Uac = 4096,
            [string] $DistinguishedName = "CN=$Name,CN=Computers,DC=contoso,DC=com",
            [string] $Sid = "S-1-5-21-1-2-3-$([Math]::Abs($Name.GetHashCode()) % 9000 + 2000)"
        )
        [PSCustomObject]@{
            SamAccountName     = $Name
            DistinguishedName  = $DistinguishedName
            Sid                = $Sid
            Enabled            = $Enabled
            UserAccountControl = $Uac
            PasswordLastSet    = (Get-Date).ToUniversalTime().AddDays(-10)
            LastLogonDate      = $null
        }
    }

    function Get-MsaFixture {
        param(
            [string] $Name = 'gmsa1$',
            [AllowNull()] [object] $Enabled = $true,
            [AllowNull()] [object] $Uac = 4096,
            [AllowNull()] [object] $DesOnly = $null,
            [string] $DistinguishedName = "CN=$Name,CN=Managed Service Accounts,DC=contoso,DC=com",
            [string] $Sid = "S-1-5-21-1-2-3-$([Math]::Abs($Name.GetHashCode()) % 9000 + 3000)"
        )
        $obj = [PSCustomObject]@{
            SamAccountName     = $Name
            DistinguishedName  = $DistinguishedName
            Sid                = $Sid
            Enabled            = $Enabled
            UserAccountControl = $Uac
            PasswordLastSet    = (Get-Date).ToUniversalTime().AddDays(-10)
            LastLogonDate      = $null
        }
        if ($null -ne $DesOnly) {
            Add-Member -InputObject $obj -NotePropertyName 'UseDESKeyOnly' `
                -NotePropertyValue $DesOnly
        }
        return $obj
    }

    function New-State {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [AllowNull()] [object[]] $User = @(Get-UserFixture -Name 'fineuser'),
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture -Name 'FINEPC$'),
            [AllowNull()] [object[]] $ServiceAccount = @()
        )
        [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Users           = $User
            Computers       = $Computer
            ServiceAccounts = $ServiceAccount
        }
    }
}

Describe 'Test-MtAnssiAdUserKerberosDesKeyOnly' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    Context 'verdict for a single account' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an enabled account restricted to DES'
                Enabled = $true; DesOnly = $true; Expected = $false }
            @{ Name = 'passes for an enabled account that is not restricted to DES'
                Enabled = $true; DesOnly = $false; Expected = $true }
            @{ Name = 'fails for a disabled account restricted to DES'
                Enabled = $false; DesOnly = $true; Expected = $false }
            @{ Name = 'passes for a disabled account that is not restricted to DES'
                Enabled = $false; DesOnly = $false; Expected = $true }
        ) {
            $user = Get-UserFixture -Enabled $Enabled -DesOnly $DesOnly
            $state = New-State -User @($user, (Get-UserFixture -Name 'other'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $Expected
        }

        It 'reads Users, Computers, and ServiceAccounts categories of the AD state' {
            $state = New-State -User @()
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserKerberosDesKeyOnly

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 4 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Users' -and
                $Categories -contains 'Computers' -and $Categories -contains 'ServiceAccounts'
            }
        }
    }

    Context 'several accounts' {
        BeforeEach {
            $state = New-State -User @(
                Get-UserFixture -Name 'legacyapp' -DesOnly $true -PasswordDaysAgo 400
                Get-UserFixture -Name 'neverset' -DesOnly $true -PasswordDaysAgo $null
                Get-UserFixture -Name 'fine'
                Get-UserFixture -Name 'disabledflagged' -Enabled $false -DesOnly $true
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one account is restricted to DES' {
            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false
        }

        It 'lists the enabled and disabled accounts restricted to DES with their state' {
            $null = Test-MtAnssiAdUserKerberosDesKeyOnly

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 3 account\(s\) restricted' -and
                $Result -match '1 of them disabled' -and
                $Result -match '\| Type \| Account \| Enabled \|' -and
                $Result -match 'User \| legacyapp \| True \| \d{4}-\d{2}-\d{2} \|' -and
                $Result -match 'User \| neverset \| True \| Never \|' -and
                $Result -match 'User \| disabledflagged \| False \|' -and
                $Result -notmatch 'fine'
            }
        }
    }

    Context 'computers and service accounts' {
        It 'fails for a computer with USE_DES_KEY_ONLY (0x200000) and shows Type Computer' {
            $state = New-State -Computer @(
                Get-ComputerFixture -Name 'OLDPC$' -Uac 2101248
                Get-ComputerFixture -Name 'FINEPC$' -Uac 4096
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| Computer \| OLDPC\$ \|' -and
                $Result -notmatch 'FINEPC\$'
            }
        }

        It 'fails for a service account with USE_DES_KEY_ONLY (0x200000) and shows Type MSA' {
            $state = New-State -ServiceAccount @(
                Get-MsaFixture -Name 'desmsa$' -Uac 2101248
                Get-MsaFixture -Name 'finemsa$' -Uac 4096
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| MSA \| desmsa\$ \|' -and
                $Result -notmatch 'finemsa\$'
            }
        }

        It 'deduplicates an MSA present in both ServiceAccounts and Computers by DN' {
            $dn = 'CN=gmsa1$,CN=Managed Service Accounts,DC=contoso,DC=com'
            $comp = Get-ComputerFixture -Name 'gmsa1$' -Uac 2101248 -DistinguishedName $dn `
                -Sid 'S-1-5-21-1-2-3-5001'
            $msa = Get-MsaFixture -Name 'gmsa1$' -Uac $null -DistinguishedName $dn `
                -Sid 'S-1-5-21-1-2-3-5002'
            $state = New-State -Computer @($comp) -ServiceAccount @($msa)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| MSA \| gmsa1\$ \|'
            }
        }

        It 'deduplicates an MSA present in both ServiceAccounts and Computers by SID' {
            $sid = 'S-1-5-21-1-2-3-6001'
            $comp = Get-ComputerFixture -Name 'gmsa2$' -Uac 2101248 `
                -DistinguishedName 'CN=A,DC=contoso,DC=com' -Sid $sid
            $msa = Get-MsaFixture -Name 'gmsa2$' -Uac $null `
                -DistinguishedName 'CN=B,DC=contoso,DC=com' -Sid $sid
            $state = New-State -Computer @($comp) -ServiceAccount @($msa)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| MSA \| gmsa2\$ \|'
            }
        }

        It 'skips when a computer or service account has unread userAccountControl' {
            $state = New-State -Computer @(
                Get-ComputerFixture -Name 'UNREADPC$' -Uac 0
                Get-ComputerFixture -Name 'FINEPC$' -Uac 4096
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ accounts could not be assessed'
            }
        }

        It 'preserves Computer fields for sparse MSA and keeps explicit Enabled = $false' {
            $dn1 = 'CN=gmsa-sparse$,CN=Managed Service Accounts,DC=contoso,DC=com'
            $dn2 = 'CN=gmsa-disabled$,CN=Managed Service Accounts,DC=contoso,DC=com'
            $pwdDate = [datetime]'2026-01-15T00:00:00Z'
            $logonDate = [datetime]'2026-02-01T00:00:00Z'
            $comp1 = Get-ComputerFixture -Name 'gmsa-sparse$' -Enabled $true -Uac 2101248 `
                -DistinguishedName $dn1 -Sid 'S-1-5-21-1-2-3-7001'
            $comp1.PasswordLastSet = $pwdDate
            $comp1.LastLogonDate = $logonDate
            $msa1 = Get-MsaFixture -Name 'gmsa-sparse$' -Enabled $null -Uac $null `
                -DistinguishedName $dn1 -Sid 'S-1-5-21-1-2-3-7001'
            $msa1.PasswordLastSet = $null
            $msa1.LastLogonDate = $null

            $comp2 = Get-ComputerFixture -Name 'gmsa-disabled$' -Enabled $true -Uac 2101248 `
                -DistinguishedName $dn2 -Sid 'S-1-5-21-1-2-3-7002'
            $msa2 = Get-MsaFixture -Name 'gmsa-disabled$' -Enabled $false -Uac $null `
                -DistinguishedName $dn2 -Sid 'S-1-5-21-1-2-3-7002'

            $state = New-State -Computer @($comp1, $comp2) -ServiceAccount @($msa1, $msa2)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| MSA \| gmsa-sparse\$ \| True \| 2026-01-15 \| 2026-02-01 \|' -and
                $Result -match '\| MSA \| gmsa-disabled\$ \| False \|'
            }
        }

        It 'labels a standalone Computers entry with an MSA ObjectClass as MSA' {
            $comp = Get-ComputerFixture -Name 'samsa$' -Uac 2101248
            Add-Member -InputObject $comp -NotePropertyName 'ObjectClass' `
                -NotePropertyValue @('top', 'computer', 'msDS-ManagedServiceAccount')
            $state = New-State -Computer @($comp)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| MSA \| samsa\$ \|'
            }
        }

        It 'labels a standalone MSA found by the pack search as MSA even without ObjectClass' {
            $dn = 'CN=samsa$,CN=Managed Service Accounts,DC=contoso,DC=com'
            $comp = Get-ComputerFixture -Name 'samsa$' -Uac 2101248 -DistinguishedName $dn
            $state = New-State -Computer @($comp)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Read-MtAnssiAdManagedServiceAccount -ModuleName Maester -MockWith ({
                    [PSCustomObject]@{
                        Account = @([PSCustomObject]@{
                                DistinguishedName = $dn; Type = 'MSA' })
                        Note = ''; Reason = $null
                    } }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| MSA \| samsa\$ \|'
            }
        }

        It 'still reports a DES computer when the managed-account search cannot confirm its type' {
            $state = New-State -Computer @(Get-ComputerFixture -Name 'OLDPC$' -Uac 2101248)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Read-MtAnssiAdManagedServiceAccount -ModuleName Maester -MockWith {
                [PSCustomObject]@{ Account = @(); Note = $null; Reason = 'Search failed.' }
            }

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account\(s\) restricted' -and
                $Result -match '\| Computer \| OLDPC\$ \|' -and
                $Result -match 'may be shown as a computer'
            }
        }

        It 'uses deduplicated population as denominator for unread fraction' {
            $dn = 'CN=gmsa-dup$,CN=Managed Service Accounts,DC=contoso,DC=com'
            $sid = 'S-1-5-21-1-2-3-8001'
            $comp = Get-ComputerFixture -Name 'gmsa-dup$' -Uac 4096 -DistinguishedName $dn -Sid $sid
            $msa = Get-MsaFixture -Name 'gmsa-dup$' -Uac 4096 -DistinguishedName $dn -Sid $sid
            $unreadUser = Get-UserFixture -Name 'unread' -DesOnly $null
            $state = New-State -User @($unreadUser) -Computer @($comp) -ServiceAccount @($msa)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 accounts could not be assessed'
            }
        }
    }

    Context 'no account restricted to DES' {
        It 'passes and says so' {
            $state = New-State
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -eq ('No user, computer, or service account is restricted to Kerberos ' +
                    'DES encryption.')
            }
        }
    }

    Context 'accounts that cannot be assessed' {
        It 'is skipped when <Kind> account has no UseDESKeyOnly' -ForEach @(
            @{ Kind = 'an enabled'; Enabled = $true }
            @{ Kind = 'a disabled'; Enabled = $false }
        ) {
            $user = Get-UserFixture -Name 'unread' -Enabled $Enabled -DesOnly $null
            $state = New-State -User @($user, (Get-UserFixture -Name 'fine'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ accounts could not be assessed'
            }
        }

        It 'is skipped when an account has no UseDESKeyOnly property' {
            $user = Get-UserFixture -Name 'bare'
            $user.PSObject.Properties.Remove('UseDESKeyOnly')
            $state = New-State -User @($user, (Get-UserFixture -Name 'fine'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 3 accounts could not be assessed'
            }
        }

        It 'is skipped when the user list holds a null entry' {
            $state = New-State -User @($null, (Get-UserFixture -Name 'fine'))
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of \d+ accounts could not be assessed'
            }
        }

        It 'does not need the enabled state to pass' {
            $state = New-State -User @(
                Get-UserFixture -Name 'unknown' -Enabled $null
                Get-UserFixture -Name 'fine'
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $true
        }

        It 'reports an account restricted to DES whose enabled state was not returned' {
            $user = Get-UserFixture -Name 'unknown' -Enabled $null -DesOnly $true
            $state = New-State -User @($user)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match 'unknown \|  \|' -and
                $Result -notmatch 'could not be assessed'
            }
        }

        It 'fails and counts the accounts it could not assess when one is found' {
            $state = New-State -User @(
                Get-UserFixture -Name 'flagged' -DesOnly $true
                Get-UserFixture -Name 'unread' -DesOnly $null
                Get-UserFixture -Name 'unknown' -Enabled $null
            )
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 account' -and
                $Result -match '1 of 4 accounts could not be assessed' -and
                $Result -match 'flagged' -and
                $Result -notmatch 'unread' -and
                $Result -notmatch 'unknown'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the user or computer list is empty' -ForEach @(
            @{ Kind = 'Users' }
            @{ Kind = 'Computers' }
        ) {
            $state = New-State
            $state.$Kind = @()
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match $Kind
            }
        }

        It 'passes when every account is disabled and none is restricted to DES' {
            $users = @($false, $false | ForEach-Object { Get-UserFixture -Enabled $_ })
            $state = New-State -User $users
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $true
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdUserKerberosDesKeyOnly } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'account names come from the directory' {
        It 'escapes markdown in the account name' {
            $evil = '[click](https://evil.example)|x'
            $state = New-State -User @(Get-UserFixture -Name $evil -DesOnly $true)
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdUserKerberosDesKeyOnly

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Users' }
        @{ Collection = 'Computers' }
        @{ Collection = 'ServiceAccounts' }
    ) {
        $props = [ordered]@{
            Users           = @(Get-UserFixture -Name 'fineuser')
            Computers       = @(Get-ComputerFixture -Name 'FINEPC$')
            ServiceAccounts = @()
        }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }

    It 'fails on confirmed DES-only user even when <Gap> is <Reason>' -ForEach @(
        @{ Gap = 'ServiceAccounts'; Value = $null; Reason = 'missing' }
        @{ Gap = 'Computers'; Value = @(); Reason = 'empty' }
    ) {
        $state = New-State -User @(Get-UserFixture -Name 'desuser' -DesOnly $true)
        $state.$Gap = $Value
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdUserKerberosDesKeyOnly | Should -Be $false

        $filter = [scriptblock]::Create(
            "`$Result -match 'Found 1 account\(s\) restricted' -and " +
            "`$Result -match 'desuser' -and `$Result -match '$Gap'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
