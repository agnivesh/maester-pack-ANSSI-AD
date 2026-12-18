BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.084.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdFutureObjectDate {
        InModuleScope Maester { Test-MtAnssiAdFutureObjectDate }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:schema = 'CN=Schema,CN=Configuration,DC=contoso,DC=com'
    # The time of the domain controller: not the time of the machine that runs the test.
    $script:dcTime = [datetime]::new(2026, 12, 18, 12, 40, 0, [DateTimeKind]::Utc)

    function New-Row {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Name, [string] $Created = '20261001000000.0Z',
            [string] $Changed = '20261001000000.0Z')
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Attribute         = @{ whenCreated = @($Created); whenChanged = @($Changed) }
        }
    }

    # Rows maps the search base to the rows the server returns; a base in Fail throws.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [hashtable] $Rows = @{},
            [string[]] $Fail = @(),
            [switch] $NoRootDse,
            [switch] $TimeFails,
            [string] $ListObjectGap = '',
            [hashtable] $RootDse = @{}
        )
        $rootDseValue = [PSCustomObject]@{
            DefaultNamingContext       = 'DC=contoso,DC=com'
            ConfigurationNamingContext = $script:config
            SchemaNamingContext        = $script:schema
        }
        foreach ($key in $RootDse.Keys) { $rootDseValue.$key = $RootDse[$key] }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
            RootDSE          = if ($NoRootDse) { $null } else { $rootDseValue }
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
        $script:rowsByBase = $Rows
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @($script:rowsByBase[$SearchBase]) | Where-Object { $_ } }
        $script:failBase = $Fail
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -in $script:failBase } -MockWith { throw 'size limit exceeded' }
    }
}

Describe 'Test-MtAnssiAdFutureObjectDate' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when the domain controller returns no object' {
            Use-Ad

            Test-MtAnssiAdFutureObjectDate | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'dc1\.contoso\.com' -and $Result -match '2026-12-18 12:40' -and
                $Result -match 'whenChanged is not replicated'
            }
        }

        It 'searches the domain, configuration and schema, later than the time plus 5 minutes' {
            Use-Ad

            $null = Test-MtAnssiAdFutureObjectDate

            foreach ($base in 'DC=contoso,DC=com', $script:config, $script:schema) {
                $filter = [scriptblock]::Create(
                    "`$SearchBase -eq '$base' -and " +
                    "`$Filter -eq '(|(whenCreated>=20261218124501.0Z)" +
                    "(whenChanged>=20261218124501.0Z))'")
                Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                    -ParameterFilter $filter
            }
        }

        It 'fails for an object changed in the future, and shows which date' {
            Use-Ad -Rows @{ 'DC=contoso,DC=com' = @(
                    (New-Row -Name 'ghost' -Changed '20270101000000.0Z')) }

            Test-MtAnssiAdFutureObjectDate | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 object\(s\)' -and
                $Result -match 'dc1\.contoso\.com' -and
                $Result -match '\| ghost \| whenChanged \| 2026-10-01 00\\?:00\\?:00 \|' -and
                $Result -match '2027-01-01 00\\?:00\\?:00 \|' -and
                $Result -match 'warning, not as a vulnerability'
            }
        }

        It 'fails for an object created in the future' {
            Use-Ad -Rows @{ $script:config = @(
                    (New-Row -Name 'late' -Created '20270101000000.0Z')) }

            Test-MtAnssiAdFutureObjectDate | Should -Be $false
        }

        It 'does not report a date that the server returned but that is not after the limit' {
            Use-Ad -Rows @{ 'DC=contoso,DC=com' = @(
                    (New-Row -Name 'near' -Changed '20261218124500.0Z')) }

            Test-MtAnssiAdFutureObjectDate | Should -Be $true
        }
    }

    Context 'what cannot be assessed' {
        It 'is skipped when Maester returned no root DSE' {
            Use-Ad -NoRootDse

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when the time of the domain controller cannot be read' {
            Use-Ad -TimeFails

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'bind failed' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when a partition cannot be read and nothing is found' {
            Use-Ad -Fail @($script:schema)

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'CN=Schema' -and
                $SkippedCustomReason -match 'size limit exceeded'
            }
        }

        It 'fails and names the partition it could not read when an object is found' {
            Use-Ad -Fail @($script:schema) -Rows @{ 'DC=contoso,DC=com' = @(
                    (New-Row -Name 'ghost' -Changed '20270101000000.0Z')) }

            Test-MtAnssiAdFutureObjectDate | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'CN=Schema' -and $Result -match 'ghost'
            }
        }

        It 'is skipped when the root DSE gives no <Name>' -ForEach @(
            @{ Name = 'ConfigurationNamingContext' }
            @{ Name = 'SchemaNamingContext' }
        ) {
            Use-Ad -RootDse @{ $Name = '' }

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'was not returned'
            }
        }

        It 'is skipped when a returned object has a date that cannot be read' {
            Use-Ad -Rows @{ 'DC=contoso,DC=com' = @((New-Row -Name 'odd' -Created 'bad')) }

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 object\(s\) returned a date'
            }
        }

        It 'is skipped when List Object mode may hide an object' {
            Use-Ad -ListObjectGap 'List Object mode may be on.'

            Test-MtAnssiAdFutureObjectDate | Should -Be $null
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode'
            }
        }
    }

    Context 'names come from the directory' {
        It 'escapes markdown in the object name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Rows @{ 'DC=contoso,DC=com' = @(
                    (New-Row -Name $evil -Changed '20270101000000.0Z')) }

            $null = Test-MtAnssiAdFutureObjectDate

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'Found 1 object' -and
                $Result -match [regex]::Escape('\[click\]\(') -and
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }
}
