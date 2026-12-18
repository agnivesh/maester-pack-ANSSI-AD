BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.107.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSsoAccount {
        InModuleScope Maester { Test-MtAnssiAdSsoAccount }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    # The time of the domain controller, not of the machine that runs the test.
    $script:dcTime = [datetime]::new(2026, 12, 18, 12, 40, 0, [DateTimeKind]::Utc)

    function Get-TickText {
        param([int] $DaysAgo)
        [string]$script:dcTime.AddDays(-$DaysAgo).ToFileTimeUtc()
    }

    # 4096 is WORKSTATION_TRUST_ACCOUNT. 16 is AES256, 4 is RC4.
    function New-SsoRow {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param(
            [string] $Name = 'AZUREADSSOACC$',
            [AllowNull()] [string] $PwdLastSet = (Get-TickText -DaysAgo 10),
            [AllowNull()] [string] $Uac = '4096',
            [AllowNull()] [string] $EncryptionType = '16',
            [string[]] $DelegateTo = @(),
            [object[]] $Rbcd = @()
        )
        $attribute = @{ sAMAccountName = @($Name) }
        if ($PwdLastSet) { $attribute['pwdLastSet'] = @($PwdLastSet) }
        if ($Uac) { $attribute['userAccountControl'] = @($Uac) }
        if ($EncryptionType) { $attribute['msDS-SupportedEncryptionTypes'] = @($EncryptionType) }
        if ($DelegateTo.Count) { $attribute['msDS-AllowedToDelegateTo'] = $DelegateTo }
        if ($Rbcd.Count) { $attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] = $Rbcd }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Computers,DC=contoso,DC=com"
            Attribute         = $attribute
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Rows = @(),
            [switch] $SearchFails,
            [switch] $TimeFails,
            [switch] $NoRootDse,
            [string] $ListObjectGap = '',
            [object] $Delegation = $null
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
            RootDSE          = if ($NoRootDse) { $null } else {
                [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            }
            Configuration    = [PSCustomObject]@{ DsHeuristics = '0' }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
        }
        $listObject = [PSCustomObject]@{ Gap = $ListObjectGap; Note = '' }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdListObjectGap -ModuleName Maester -MockWith (
            { $listObject }.GetNewClosure())
        if ($TimeFails) {
            Mock Read-MtAnssiAdDirectoryTime -ModuleName Maester -MockWith { throw 'bind failed' }
        } else {
            Mock Read-MtAnssiAdDirectoryTime -ModuleName Maester -MockWith {
                [PSCustomObject]@{ Time = $script:dcTime; Server = 'dc1.contoso.com' } }
        }
        $script:ssoRows = $Rows
        if ($SearchFails) {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'busy' }
        } else {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:ssoRows }
        }
        # Only a test that gives a descriptor mocks the parser: a row without one must reach the
        # real code, which is not called for it.
        if ($Delegation) {
            $script:delegation = $Delegation
            Mock Get-MtAnssiAdResourceDelegationPrincipal -ModuleName Maester -MockWith {
                $script:delegation }
        }
    }
}

Describe 'Test-MtAnssiAdSsoAccount' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'unexpected search' }
    }

    Context 'searches' {
        It 'finds the account by name and by the Entra Seamless SSO service names' {
            Use-Ad

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq 'DC=contoso,DC=com' -and
                $Filter -match 'sAMAccountName=AZUREADSSOACC\$' -and
                $Filter -match '\(servicePrincipalName=HTTP/autologon\.microsoftazuread-sso' -and
                $Filter -match '\(servicePrincipalName=HOST/autologon\.microsoftazuread-sso' -and
                $Filter -match 'servicePrincipalName=RestrictedKrbHost/autologon\.' -and
                $Filter -match '\(servicePrincipalName=HTTP/aadg\.windows\.net\.nsatc\.net\)' -and
                $Filter -notmatch 'servicePrincipalName=\*' -and
                $BinaryAttribute -contains 'msDS-AllowedToActOnBehalfOfOtherIdentity'
            }
        }
    }

    Context 'no account' {
        It 'passes with the reason when the search worked and found none' {
            Use-Ad

            Test-MtAnssiAdSsoAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'no account of Microsoft Entra seamless single sign-on' -and
                $Result -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped when List Object mode may hide the account' {
            Use-Ad -ListObjectGap 'List Object mode may be on.'

            Test-MtAnssiAdSsoAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }

        It 'is skipped when the search fails' {
            Use-Ad -SearchFails

            Test-MtAnssiAdSsoAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'busy' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when Maester returned no root DSE' {
            Use-Ad -NoRootDse

            Test-MtAnssiAdSsoAccount | Should -Be $null
        }

        It 'is skipped when the time of the domain controller cannot be read' {
            Use-Ad -TimeFails -Rows @(New-SsoRow)

            Test-MtAnssiAdSsoAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'bind failed'
            }
        }
    }

    Context 'an account that is as Microsoft asks' {
        It 'passes: password 10 days old, AES, no delegation' {
            Use-Ad -Rows @(New-SsoRow)

            Test-MtAnssiAdSsoAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'AZUREADSSOACC' -and $Result -match '10 days'
            }
        }

        It 'passes at exactly 30 days' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 30))

            Test-MtAnssiAdSsoAccount | Should -Be $true
        }

        It 'finds the account by its service name when it was renamed' {
            Use-Ad -Rows @(New-SsoRow -Name 'SSO-RENAMED$')

            Test-MtAnssiAdSsoAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'SSO-RENAMED' }
        }
    }

    Context 'findings' {
        It 'fails when the password is older than 30 days, and says the source' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 31))

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '31 days' -and $Result -match 'every 30 days' -and
                $Result -match 'dc1\.contoso\.com'
            }
        }

        It 'fails when the password was never set' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet '0')

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'never' }
        }

        It 'fails for <Name>' -ForEach @(
            @{ Name = 'unconstrained delegation'; Uac = '528384'; Match = 'unconstrained' }
            @{ Name = 'protocol transition'; Uac = '16781312'; Match = 'protocol transition' }
        ) {
            Use-Ad -Rows @(New-SsoRow -Uac $Uac)

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match $Match }
        }

        It 'fails for constrained delegation from the account' {
            Use-Ad -Rows @(New-SsoRow -DelegateTo @('cifs/dc1.contoso.com'))

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'msDS-AllowedToDelegateTo' -and $Result -match 'cifs/dc1'
            }
        }

        It 'fails for resource-based delegation to the account, and names who' {
            Use-Ad -Rows @(New-SsoRow -Rbcd @(, [byte[]]@(1, 2, 3))) -Delegation (
                [PSCustomObject]@{ Parsed = $true; Principal = @('CONTOSO\evil$')
                    Unsettled = $false })

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'resource-based' -and $Result -match 'evil'
            }
        }

        It 'fails for RC4 without AES' {
            Use-Ad -Rows @(New-SsoRow -EncryptionType '4')

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'RC4' }
        }

        It 'passes with a note when RC4 is enabled next to AES' {
            Use-Ad -Rows @(New-SsoRow -EncryptionType '28')

            Test-MtAnssiAdSsoAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'RC4' }
        }

        It 'fails for <Name>: a set value with no AES type' -ForEach @(
            @{ Name = 'DES only'; Types = '3' }
            @{ Name = 'a feature bit only'; Types = '65536' }
        ) {
            Use-Ad -Rows @(New-SsoRow -EncryptionType $Types)

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'no AES type' }
        }

        It 'shows a value from the directory once escaped in the table' {
            Use-Ad -Rows @(New-SsoRow -DelegateTo @('cifs/[x]'))

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match [regex]::Escape('lists cifs/\[x\]') -and
                $Result -notmatch [regex]::Escape('cifs/\\')
            }
        }

        It 'passes with a note when the encryption types are not set' {
            Use-Ad -Rows @(New-SsoRow -EncryptionType $null)

            Test-MtAnssiAdSsoAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'msDS-SupportedEncryptionTypes is not set' -and
                $Result -match 'does not show'
            }
        }

        It 'judges every account found' {
            Use-Ad -Rows @(New-SsoRow -Name 'AZUREADSSOACC$'
                (New-SsoRow -Name 'SECOND$' -PwdLastSet (Get-TickText -DaysAgo 90)))

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'SECOND' -and $Result -match '90 days'
            }
        }
    }

    Context 'severity' {
        It 'is <Severity> for <Name>' -ForEach @(
            @{ Name = 'a password 31 days old'; Severity = 'Medium'; Days = 31 }
            @{ Name = 'a password 90 days old'; Severity = 'Medium'; Days = 90 }
            @{ Name = 'a password 91 days old'; Severity = 'High'; Days = 91 }
        ) {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo $Days))

            $null = Test-MtAnssiAdSsoAccount

            $filter = [scriptblock]::Create("`$Severity -eq '$Severity'")
            Should -Invoke @script:detail -ParameterFilter $filter
        }

        It 'is High for a password that was never set' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet '0')

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'is High for delegation, even when the password is only 31 days old' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 31) `
                    -DelegateTo @('cifs/dc1'))

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'is High for an encryption type without AES, even when the password is 31 days old' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 31) -EncryptionType '4')

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }

        It 'is the worst severity of several accounts' {
            Use-Ad -Rows @(
                New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 40)
                New-SsoRow -Name 'SECOND$' -PwdLastSet (Get-TickText -DaysAgo 200))

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter { $Severity -eq 'High' }
        }
    }

    Context 'List Object mode with an account found' {
        It 'is skipped when the visible account is healthy, because another may be hidden' {
            Use-Ad -ListObjectGap 'List Object mode may be on.' -Rows @(New-SsoRow)

            Test-MtAnssiAdSsoAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode' -and
                $SkippedCustomReason -match 'AZUREADSSOACC'
            }
        }

        It 'fails for a finding and gives the doubt' {
            Use-Ad -ListObjectGap 'List Object mode may be on.' -Rows @(
                New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 200))

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'List Object mode' }
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when <Name> was not read' -ForEach @(
            @{ Name = 'pwdLastSet'; Row = { New-SsoRow -PwdLastSet $null } }
            @{ Name = 'userAccountControl'; Row = { New-SsoRow -Uac $null } }
        ) {
            Use-Ad -Rows @(& $Row)

            Test-MtAnssiAdSsoAccount | Should -Be $null
            $filter = [scriptblock]::Create("`$SkippedCustomReason -match '$Name'")
            Should -Invoke @script:detail -ParameterFilter $filter
        }

        It 'is skipped when the delegation descriptor cannot be read' {
            Use-Ad -Rows @(New-SsoRow -Rbcd @(, [byte[]]@(1))) -Delegation (
                [PSCustomObject]@{ Parsed = $false; Principal = @(); Unsettled = $false })

            Test-MtAnssiAdSsoAccount | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'msDS-AllowedToActOnBehalfOfOtherIdentity'
            }
        }

        It 'fails for a finding and names what could not be assessed' {
            Use-Ad -Rows @(New-SsoRow -PwdLastSet (Get-TickText -DaysAgo 40) -Uac $null)

            Test-MtAnssiAdSsoAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '40 days' -and $Result -match 'userAccountControl was not read'
            }
        }
    }

    Context 'names come from the directory' {
        It 'escapes markdown in the account name' {
            Use-Ad -Rows @(New-SsoRow -Name '[click](https://evil.example)|x' -PwdLastSet (
                    Get-TickText -DaysAgo 40))

            $null = Test-MtAnssiAdSsoAccount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }
}
