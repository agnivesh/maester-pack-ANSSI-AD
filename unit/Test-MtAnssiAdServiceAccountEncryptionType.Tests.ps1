BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.057.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdServiceAccountEncryptionType {
        InModuleScope Maester { Test-MtAnssiAdServiceAccountEncryptionType }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # A user with a service principal name, as the pack's own search returns it. A value of
    # $null leaves the attribute out.
    function Get-Row {
        param(
            [string] $Name = 'svc_sql',
            [object] $Types = '24',
            [object] $Uac = '512',
            [string[]] $Spn = @('MSSQLSvc/sql1.contoso.com:1433'),
            [string] $KrbtgtNumber,
            [string[]] $Class = @('top', 'person', 'user')
        )
        $values = @{ sAMAccountName = @($Name); servicePrincipalName = $Spn }
        if ($Class) { $values['objectClass'] = $Class }
        if ($null -ne $Types) { $values['msDS-SupportedEncryptionTypes'] = @([string]$Types) }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        if ($KrbtgtNumber) { $values['msDS-SecondaryKrbTgtNumber'] = @($KrbtgtNumber) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Get-Krbtgt {
        Get-Row -Name 'krbtgt' -Types $null -Uac '514' -Spn @('kadmin/changepw')
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Row = @((Get-Krbtgt), (Get-Row)),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' },
            [string] $DsHeuristics = '0',
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Domain        = $Domain; ProtocolEvidence = $script:evidence
            Configuration = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdServiceAccountEncryptionType' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes for <Types>, which declares AES' -ForEach @(
            @{ Types = '8' }, @{ Types = '16' }, @{ Types = '24' }, @{ Types = '28' }
            @{ Types = '-2147483620' }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types $Types))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
        }

        It 'fails for <Label>, which declares no AES' -ForEach @(
            @{ Label = 'RC4 only'; Types = '4' }
            @{ Label = 'DES and RC4'; Types = '7' }
            @{ Label = 'zero'; Types = '0' }
            @{ Label = 'AES session keys only'; Types = '32' }
            @{ Label = 'no value'; Types = $null }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types $Types))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
        }

        It 'fails when one of several accounts has no AES' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row), (Get-Row -Name 'svc_web' -Types '4'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
        }

        It 'reports a disabled account' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types '4' -Uac '514'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
        }

        It 'shows an empty enabled state for a userAccountControl of <Uac>' -ForEach @(
            @{ Uac = '0' }, @{ Uac = '-1' }, @{ Uac = 'x' }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types '4' -Uac $Uac))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'svc\\_sql \|  \| MSSQLSvc'
            }
        }

        It 'reports an account whose enabled state was not read' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types '4' -Uac $null))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
        }

        It 'does not judge the krbtgt accounts of the domain and of the RODCs' {
            Use-Ad -Row @(
                Get-Krbtgt
                Get-Row -Name 'KRBTGT_123' -Types $null -Spn @('kadmin/changepw') `
                    -KrbtgtNumber '123'
            )

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
        }

        It 'judges krbtgt_<number> when it has no msDS-SecondaryKrbTgtNumber' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Name 'krbtgt_2024' -Types $null))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'krbtgt\\_2024' }
        }

        It 'judges <Name>, which is not a krbtgt account of the KDC' -ForEach @(
            @{ Name = 'krbtgt_web' }, @{ Name = 'krbtgt_' }, @{ Name = 'krbtgt_12a' }
            @{ Name = 'krbtgtsvc' }, @{ Name = 'krbtgt_1.2' }, @{ Name = "krbtgt_12`n" }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Name $Name -Types $null -KrbtgtNumber '12'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 user accounts with a service principal name do not'
            }
        }

        It 'fails beside an account whose value is not a number' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types '4'), (Get-Row -Name 'odd' -Types 'x'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 service accounts could not be assessed'
            }
        }
    }

    Context 'result text' {
        It 'counts the service accounts and names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdServiceAccountEncryptionType

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 user accounts with a service principal name' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner from dc1\.contoso\.com'
            }
        }

        It 'says so when no account other than krbtgt has a service principal name' {
            Use-Ad -Row @(Get-Krbtgt)

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No user account other than the krbtgt accounts of the key ' +
                'distribution center has a service principal name'
            }
        }

        It 'lists the accounts without AES, escaped, with state, name and value' {
            Use-Ad -Row @(
                Get-Krbtgt
                Get-Row
                Get-Row -Name 'svc_*web' -Types '4' -Uac '514' -Spn @('HTTP/web1', 'HTTP/web2')
            )

            Test-MtAnssiAdServiceAccountEncryptionType

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 user accounts with a service principal name do not' -and
                $Result -match 'svc\\_\\\*web \| False \| HTTP/web1, HTTP/web2 \|' -and
                $Result -match 'HTTP/web2 \| RC4 \\\(0x4\\\)' -and
                $Result -notmatch 'svc\\_sql'
            }
        }
    }

    Context 'objects that may have been missed' {
        It 'leaves out a <Name> without AES' -ForEach @(
            @{ Name = 'computer'; Class = @('top', 'person', 'user', 'computer') }
            @{ Name = 'object of another class'; Class = @('top', 'serviceConnectionPoint') }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row), (Get-Row -Name 'x' -Types '4' -Class $Class))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '^All 1 user accounts' -and $Result -notmatch 'dSHeuristics' -and
                $Result -match 'service principal names the identity cannot read is not found' -and
                $Result -match 'contents the identity may not list go unnoticed'
            }
        }

        It '<Verb> when an account without AES hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Types = '24'; Expected = $null }
            @{ Verb = 'fails'; Types = '4'; Expected = $false }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types $Types),
                (Get-Row -Name 'h1' -Types $null -Class @()),
                (Get-Row -Name 'h2' -Types 'x' -Class @()))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 2 objects that hide their ' +
                    'class from the identity and may be user accounts without AES\. An')
            }
        }

        It 'passes when an account that hides its class declares AES' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Class @()))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
        }

        It 'counts the accounts without AES that hide their class when no user was returned' {
            Use-Ad -Row @((Get-Row -Name 'h1' -Types $null -Class @()),
                (Get-Row -Name 'h2' -Types '24' -Class @()))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match ('^Not assessed: 1 objects that hide their class .*' +
                    'received none whose class is user\.')
            }
        }

        It 'is skipped when only objects that are no user were returned' {
            Use-Ad -Row @(Get-Row -Class @('top', 'person', 'user', 'computer'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'received none'
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Types = '24'; Expected = $null }
            @{ Verb = 'fails'; Types = '4'; Expected = $false }
        ) {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row -Types $Types)) -DsHeuristics '001'

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdServiceAccountEncryptionType | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'List Object mode'
            }
        }
    }

    Context 'data requested' {
        It 'reads every object with a service principal name, with its class' {
            Use-Ad

            Test-MtAnssiAdServiceAccountEncryptionType

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(servicePrincipalName=*)' -and
                ($Attribute -join ',') -eq ('objectClass,sAMAccountName,servicePrincipalName,' +
                    'msDS-SupportedEncryptionTypes,userAccountControl,' +
                    'msDS-SecondaryKrbTgtNumber')
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when Maester returned no domain' {
            Use-Ad -Domain $null

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Denied.' }

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when the read returns no account, not even krbtgt' {
            Use-Ad -Row @()

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'received none'
            }
        }

        It 'is skipped when no finding is made but a value is not a number' {
            Use-Ad -Row @((Get-Krbtgt), (Get-Row), (Get-Row -Name 'odd' -Types 'x'))

            Test-MtAnssiAdServiceAccountEncryptionType | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 service accounts could not be assessed'
            }
        }
    }
}
