BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.034.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedServicePrincipalName {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedServicePrincipalName }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-User {
        param(
            [string] $Name = 'alice',
            [string[]] $Spn = @(),
            [bool] $Enabled = $true,
            [object] $LastSet = [datetime]::UtcNow.AddDays(-10),
            [object] $UserAccountControl = 512
        )
        Get-FixtureObject -Name $Name -Rid '1100' -Extra @{
            ServicePrincipalName = [string[]]$Spn
            Enabled              = $Enabled
            PasswordLastSet      = $LastSet
            UserAccountControl   = $UserAccountControl
        }
    }

    $script:psoDn = 'CN=SPN Admins PSO,CN=Password Settings Container,CN=System,DC=contoso,DC=com'

    function Use-SpnAd {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $User = @(Get-User),
            [object[]] $Computer = @(Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{
                    PrimaryGroupId = 515; UserAccountControl = 4096 }),
            [object[]] $Group = @(Get-FixtureGroup),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [hashtable] $Resultant = @{},
            [hashtable] $EncTypes = @{},
            [int] $MinLength = 32,
            [string] $MaxAge = '-315360000000000',
            [string] $WhenChanged = (
                [datetime]::UtcNow.AddDays(-30).ToString('yyyyMMddHHmmss') + '.0Z'),
            [bool] $PsoReadable = $true,
            [bool] $ThrowOnExceptionRead = $false,
            [switch] $OmitMinLength,
            [switch] $OmitMaxAge,
            [switch] $OmitWhenChanged,
            [switch] $HasFreshUac,
            [AllowNull()] [object] $FreshUac
        )
        Use-PrivilegedAd -User $User -Computer $Computer -Group $Group -Member $Member
        $names = $Resultant.Keys + $EncTypes.Keys | Select-Object -Unique
        $accountRows = foreach ($name in $names) {
            $attr = @{}
            if ($null -ne $Resultant[$name]) { $attr['msDS-ResultantPSO'] = @($Resultant[$name]) }
            if ($null -ne $EncTypes[$name]) {
                $attr['msDS-SupportedEncryptionTypes'] = @([string]$EncTypes[$name])
            }
            $freshUser = $User | Where-Object { $_.Name -eq $name } | Select-Object -First 1
            $freshUac = if ($HasFreshUac) { $FreshUac } else { $freshUser.UserAccountControl }
            if ($null -ne $freshUac) { $attr['userAccountControl'] = @([string]$freshUac) }
            if ($null -ne $freshUser.PasswordLastSet) {
                $attr['pwdLastSet'] = @([string]$freshUser.PasswordLastSet.ToFileTimeUtc())
            }
            [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $name; Attribute = $attr }
        }
        $pscAttr = @{ objectClass = @('top', 'msDS-PasswordSettingsContainer') }
        if ($PsoReadable) { $pscAttr['whenCreated'] = @('20200101000000.0Z') }
        $psoAttr = @{
            objectClass  = @('top', 'msDS-PasswordSettings')
            whenCreated  = @('20200101000000.0Z')
        }
        if (-not $OmitMinLength) { $psoAttr['msDS-MinimumPasswordLength'] = @([string]$MinLength) }
        if (-not $OmitMaxAge) { $psoAttr['msDS-MaximumPasswordAge'] = @($MaxAge) }
        if (-not $OmitWhenChanged) { $psoAttr['whenChanged'] = @($WhenChanged) }
        $psoRows = @(
            [PSCustomObject]@{ DistinguishedName = 'CN=PSC'; Attribute = $pscAttr }
            [PSCustomObject]@{ DistinguishedName = $script:psoDn; Attribute = $psoAttr }
        )
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(|(distinguishedName=*'
        } -MockWith ({
                if ($ThrowOnExceptionRead) { throw 'LDAP read failed' }
                $accountRows
            }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*(objectClass=msDS-PasswordSettingsContainer)*'
        } -MockWith ({
                if ($ThrowOnExceptionRead) { throw 'LDAP read failed' }
                $psoRows
            }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPrivilegedServicePrincipalName' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no privileged user account has a service principal name' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }

        It 'fails for a privileged user account with a service principal name' {
            Use-SpnAd -User @(Get-User -Spn 'MSSQLSvc/sql1.contoso.com:1433')

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'fails for a disabled privileged user account too' {
            Use-SpnAd -User @(Get-User -Spn 'http/web1' -Enabled $false)

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'passes for a privileged computer account, which has service principal names' {
            $computer = Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 532480
                ServicePrincipalName = [string[]]@('ldap/dc1.contoso.com') }
            $groups = Get-FixtureGroup -Also 'Domain Controllers'
            Use-PrivilegedAd -User @(Get-User) -Computer @($computer) -Group $groups

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }

        It 'passes for a user account with a service principal name that is not privileged' {
            Use-PrivilegedAd -User @((Get-User), (Get-User -Name 'svc' -Spn 'http/web1'))

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }
    }

    Context 'result text' {
        It 'counts the privileged user accounts and names the identity when it passes' {
            Use-PrivilegedAd -User @(Get-User)

            Test-MtAnssiAdPrivilegedServicePrincipalName

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 1 privileged user accounts has a service' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their service principal names, escaped' {
            Use-SpnAd -User @(Get-User -Spn 'http/web_1', 'cifs/x')

            Test-MtAnssiAdPrivilegedServicePrincipalName

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged user accounts have a service principal name' -and
                $Result -match '\| http/web\\_1, cifs/x \|' -and
                $Result -match '\| Password last set \| Last logon \| Privileged through \|' -and
                $Result -match '\| http/web\\_1, cifs/x \| \d{4}-\d{2}-\d{2} \| \d{4}-\d{2}-\d{2} \|'
            }
        }
    }

    Context 'ANSSI PSO and AES-only exception' {
        It 'exempts a privileged user with SPN when all 4 criteria hold (<Label>)' -ForEach @(
            @{ Label = 'AES128+AES256, 32 chars, 365d'; Enc = 0x18; Min = 32
                Age = '-315360000000000' }
            @{ Label = 'AES128 only'; Enc = 0x8; Min = 32; Age = '-315360000000000' }
            @{ Label = 'AES256 only, 1094d'; Enc = 0x10; Min = 40; Age = '-945216000000000' }
        ) {
            Use-SpnAd -User @(Get-User -Spn 'http/web1') `
                -Resultant @{ alice = $script:psoDn } -EncTypes @{ alice = $Enc } `
                -MinLength $Min -MaxAge $Age

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
        }

        It 'reports only the non-exempted account when another is exempted' {
            $users = @(
                (Get-User -Name 'alice' -Spn 'http/web1')
                (Get-User -Name 'bob' -Spn 'http/web2')
            )
            Use-SpnAd -User $users -Member @{ 'Domain Admins' = @('alice', 'bob') } `
                -Resultant @{ alice = $script:psoDn; bob = $script:psoDn } `
                -EncTypes @{ alice = 0x18; bob = 0x1C }

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 privileged user accounts have a service principal name' -and
                $Result -match 'bob' -and
                $Result -notmatch 'alice'
            }
        }

        It 'fails when <Label>' -ForEach @(
            @{ Label = 'PSO minimum length is below 32'; Min = 31 }
            @{ Label = 'PSO maximum password age is 3 years (1095d)'; Age = '-946080000000000' }
            @{ Label = 'PSO maximum password age never expires (0)'; Age = '0' }
            @{ Label = 'PSO maximum password age never expires (MinValue)'
                Age = '-9223372036854775808' }
            @{ Label = 'PSO maximum password age is positive'; Age = '864000000000' }
            @{ Label = 'PasswordLastSet is older than PSO whenChanged'
                PwdDate = [datetime]::new(2026, 1, 1, 11, 59, 59, [System.DateTimeKind]::Utc) }
            @{ Label = 'PasswordLastSet equals PSO whenChanged'
                SameDate = $true }
            @{ Label = 'PasswordLastSet is null'; NullPwdDate = $true }
            @{ Label = 'msDS-SupportedEncryptionTypes includes RC4 (0x1C)'; Enc = 0x1C }
            @{ Label = 'msDS-SupportedEncryptionTypes includes DES (0x19)'; Enc = 0x19 }
            @{ Label = 'msDS-SupportedEncryptionTypes has no AES (0)'; Enc = 0 }
            @{ Label = 'msDS-SupportedEncryptionTypes is null'; NullEnc = $true }
            @{ Label = 'account has no resultant PSO'; NoPso = $true }
            @{ Label = 'UserAccountControl has USE_DES_KEY_ONLY'; Uac = (512 -bor 0x200000) }
            @{ Label = 'UserAccountControl has DONT_EXPIRE_PASSWORD'; Uac = (512 -bor 0x10000) }
            @{ Label = 'UserAccountControl has SMARTCARD_REQUIRED'; Uac = (512 -bor 0x40000) }
            @{ Label = 'UserAccountControl is 0 (unread)'; ZeroUac = $true }
            @{ Label = 'UserAccountControl is null'; NullUac = $true }
        ) {
            $whenChangedDate = [datetime]::new(2026, 1, 1, 12, 0, 0, [System.DateTimeKind]::Utc)
            $whenChangedStr = $whenChangedDate.ToString('yyyyMMddHHmmss') + '.0Z'
            $pwdDate = if ($NullPwdDate) { $null }
            elseif ($SameDate) { $whenChangedDate }
            elseif ($PwdDate) { $PwdDate }
            else { $whenChangedDate.AddDays(1) }

            $uac = if ($NullUac) { $null }
            elseif ($ZeroUac) { 0 }
            elseif ($Uac) { $Uac }
            else { 512 }
            $resultant = if ($NoPso) { @{} } else { @{ alice = $script:psoDn } }
            $encTypes = if ($NullEnc) { @{} }
            elseif ($null -ne $Enc) { @{ alice = $Enc } }
            else { @{ alice = 0x18 } }

            Use-SpnAd -User @(Get-User -Spn 'http/web1' -LastSet $pwdDate `
                    -UserAccountControl $uac) `
                -Resultant $resultant -EncTypes $encTypes `
                -MinLength $(if ($Min) { $Min } else { 32 }) `
                -MaxAge $(if ($Age) { $Age } else { '-315360000000000' }) `
                -WhenChanged $whenChangedStr

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'fails when the fresh LDAP row has USE_DES_KEY_ONLY but the cached user does not' {
            Use-SpnAd -User @(Get-User -Spn 'http/web1' -UserAccountControl 512) `
                -Resultant @{ alice = $script:psoDn } -EncTypes @{ alice = 0x18 } `
                -HasFreshUac -FreshUac (512 -bor 0x200000)

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
        }

        It 'fails when PSO is missing <Label>' -ForEach @(
            @{ Label = 'msDS-MinimumPasswordLength'; Omit = 'OmitMinLength' }
            @{ Label = 'msDS-MaximumPasswordAge'; Omit = 'OmitMaxAge' }
            @{ Label = 'whenChanged'; Omit = 'OmitWhenChanged' }
        ) {
            $splat = @{ $Omit = $true }
            Use-SpnAd -User @(Get-User -Spn 'http/web1') `
                -Resultant @{ alice = $script:psoDn } -EncTypes @{ alice = 0x18 } @splat

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'exception could not be verified'
            }
        }

        It 'fails closed and notes the gap when PSOs are unreadable' {
            Use-SpnAd -User @(Get-User -Spn 'http/web1') `
                -Resultant @{ alice = $script:psoDn } -EncTypes @{ alice = 0x18 } `
                -PsoReadable $false

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'exception could not be verified'
            }
        }

        It 'fails closed and notes the gap when the exception LDAP search throws' {
            Use-SpnAd -User @(Get-User -Spn 'http/web1') `
                -Resultant @{ alice = $script:psoDn } -EncTypes @{ alice = 0x18 } `
                -ThrowOnExceptionRead $true

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'exception could not be verified'
            }
        }

        It 'does not query PSO or encryption attributes when no privileged user has an SPN' {
            Use-SpnAd -User @(Get-User) -ThrowOnExceptionRead $true

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(|(distinguishedName=*'
            } -Times 0 -Exactly
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '*(objectClass=msDS-PasswordSettingsContainer)*'
            } -Times 0 -Exactly
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-PrivilegedAd -User @(Get-User) -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -BeNullOrEmpty
        }

        It 'is skipped with the reason when the privileged accounts cannot be listed' {
            Use-PrivilegedAd -Group @(Get-FixtureObject -Name 'Administrators' -Rid 'S-1-5-32-544')

            Test-MtAnssiAdPrivilegedServicePrincipalName | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot be listed'
            }
        }
    }
}
