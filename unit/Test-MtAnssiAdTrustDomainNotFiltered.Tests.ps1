BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.035.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdTrustDomainNotFiltered {
        InModuleScope Maester { Test-MtAnssiAdTrustDomainNotFiltered }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-TrustFixture {
        param(
            [string] $Partner,
            [AllowNull()] [object] $Direction = 2,
            [AllowNull()] [object] $Type = 2,
            [AllowNull()] [object] $Attributes = 0
        )
        [PSCustomObject]@{
            TrustPartner    = $Partner
            TrustDirection  = $Direction
            TrustType       = $Type
            TrustAttributes = $Attributes
        }
    }
}

Describe 'Test-MtAnssiAdTrustDomainNotFiltered' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    # Direction: 0 disabled, 1 inbound, 2 outbound, 3 bidirectional.
    # Type: 1 downlevel, 2 uplevel, 3 MIT, 4 DCE.
    # Attributes: 0x4 QUARANTINED_DOMAIN, 0x8 FOREST_TRANSITIVE, 0x20 WITHIN_FOREST,
    # 0x40 TREAT_AS_EXTERNAL, 0x80 USES_RC4_ENCRYPTION (MIT only).
    Context 'verdict for a single trust relationship' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an outbound external trust without quarantine'
                Direction = 2; Type = 2; Attributes = 0x0; Expected = $false }
            @{ Name = 'fails for a bidirectional external trust without quarantine'
                Direction = 3; Type = 2; Attributes = 0x0; Expected = $false }
            @{ Name = 'fails for an outbound downlevel (NT4) trust without quarantine'
                Direction = 2; Type = 1; Attributes = 0x0; Expected = $false }
            @{ Name = 'fails when only unrelated flags are set'
                Direction = 2; Type = 2; Attributes = 0x12; Expected = $false }
            @{ Name = 'passes for a quarantined outbound trust'
                Direction = 2; Type = 2; Attributes = 0x4; Expected = $true }
            @{ Name = 'passes for a quarantined bidirectional trust with other flags'
                Direction = 3; Type = 2; Attributes = 0x14; Expected = $true }
            @{ Name = 'passes for a trust within the forest'
                Direction = 2; Type = 2; Attributes = 0x20; Expected = $true }
            @{ Name = 'passes for a forest trust'
                Direction = 2; Type = 2; Attributes = 0x8; Expected = $true }
            @{ Name = 'passes for a forest trust treated as external (not evaluated here)'
                Direction = 2; Type = 2; Attributes = 0x48; Expected = $true }
            @{ Name = 'passes for an inbound-only trust'
                Direction = 1; Type = 2; Attributes = 0x0; Expected = $true }
            @{ Name = 'passes for a disabled trust'
                Direction = 0; Type = 2; Attributes = 0x0; Expected = $true }
            @{ Name = 'passes for an MIT realm trust'
                Direction = 2; Type = 3; Attributes = 0x80; Expected = $true }
            @{ Name = 'passes for a DCE realm trust'
                Direction = 2; Type = 4; Attributes = 0x0; Expected = $true }
        ) {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'partner.example' -Direction $Direction `
                        -Type $Type -Attributes $Attributes)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $Expected
        }

        It 'reads only the Trusts category of the AD state' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustDomainNotFiltered

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { @($Categories).Count -eq 2 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Trusts' }
        }
    }

    Context 'several trust relationships' {
        BeforeEach {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(
                    Get-TrustFixture -Partner 'bad.example'
                    Get-TrustFixture -Partner 'good.example' -Attributes 0x4
                    Get-TrustFixture -Partner 'worse.example' -Direction 3 -Type 1 -Attributes 0x2D0
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one trust is unfiltered' {
            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $false
        }

        It 'lists only the unfiltered trusts with their direction and type' {
            $null = Test-MtAnssiAdTrustDomainNotFiltered

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'bad\.example \| Outbound \| Uplevel' -and
                $Result -match 'worse\.example \| Bidirectional \| Downlevel' -and
                $Result -match 'Found 2 outbound' -and
                $Result -notmatch 'good\.example'
            }
        }

        It 'shows the decoded trust attributes with their hexadecimal value' {
            $null = Test-MtAnssiAdTrustDomainNotFiltered

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match 'bad\.example \| Outbound \| Uplevel .* \| None \(0x0\) \|' -and
                $text -match ('worse\.example \| Bidirectional \| Downlevel .* \| ' +
                    'CROSS_ORGANIZATION, TREAT_AS_EXTERNAL, USES_RC4_ENCRYPTION, ' +
                    'CROSS_ORGANIZATION_NO_TGT_DELEGATION \(0x2D0\) \|')
            }
        }
    }

    Context 'no trust relationship' {
        It 'passes and says so when the trust list is empty' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No trust relationship is configured'
            }
        }

        It 'says no unfiltered trust was found when all trusts are filtered' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'good.example' -Attributes 0x4)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No unfiltered outbound domain trust relationship was found'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a trust has no <Property>' -ForEach @(
            @{ Property = 'TrustDirection' }
            @{ Property = 'TrustType' }
            @{ Property = 'TrustAttributes' }
        ) {
            $trust = Get-TrustFixture -Partner 'unread.example' -Attributes 0x4
            $trust.$Property = $null
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @($trust, (Get-TrustFixture -Partner 'good.example' -Attributes 0x4))
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 trust relationships could not be assessed'
            }
        }

        It 'is skipped when the trust list holds a null entry' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @($null)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 1 trust relationships could not be assessed'
            }
        }

        It 'fails and counts the trusts it could not assess when an unfiltered trust is found' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(
                    Get-TrustFixture -Partner 'bad.example'
                    Get-TrustFixture -Partner 'unread.example' -Direction $null
                    $null
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 outbound' -and
                $Result -match '2 of 3 trust relationships could not be assessed' -and
                $Result -match 'bad\.example' -and
                $Result -notmatch 'unread\.example'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdTrustDomainNotFiltered } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'trust names come from the directory' {
        It 'escapes markdown in the trust partner name' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner '[click](https://evil.example)|x')
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustDomainNotFiltered

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Trusts' }
    ) {
        $props = [ordered]@{ Trusts = @() }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdTrustDomainNotFiltered | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
