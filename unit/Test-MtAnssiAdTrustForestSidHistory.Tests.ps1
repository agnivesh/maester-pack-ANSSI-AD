BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.036.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdTrustForestSidHistory {
        InModuleScope Maester { Test-MtAnssiAdTrustForestSidHistory }
    }

    $script:rootDomain = [PSCustomObject]@{ DnsRoot = 'contoso.com'; Forest = 'contoso.com' }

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

Describe 'Test-MtAnssiAdTrustForestSidHistory' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    # Direction: 0 disabled, 1 inbound, 2 outbound, 3 bidirectional.
    # Attributes: 0x4 QUARANTINED_DOMAIN, 0x8 FOREST_TRANSITIVE, 0x10 CROSS_ORGANIZATION,
    # 0x20 WITHIN_FOREST, 0x40 TREAT_AS_EXTERNAL, 0x400 PIM_TRUST.
    Context 'verdict for a single trust relationship' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an outbound forest trust with SID history enabled'
                Direction = 2; Attributes = 0x48; Expected = $false }
            @{ Name = 'fails for a bidirectional forest trust with SID history enabled'
                Direction = 3; Attributes = 0x48; Expected = $false }
            @{ Name = 'fails when other flags are set as well'
                Direction = 2; Attributes = 0x58; Expected = $false }
            @{ Name = 'fails for a PIM trust: PIM_TRUST with TREAT_AS_EXTERNAL'
                Direction = 2; Attributes = 0x448; Expected = $false }
            @{ Name = 'passes for PIM_TRUST without TREAT_AS_EXTERNAL, which ignores it'
                Direction = 2; Attributes = 0x408; Expected = $true }
            @{ Name = 'passes for a forest trust with default filtering'
                Direction = 2; Attributes = 0x8; Expected = $true }
            @{ Name = 'passes for a forest trust with only unrelated flags'
                Direction = 2; Attributes = 0x18; Expected = $true }
            @{ Name = 'passes for an inbound-only forest trust with SID history enabled'
                Direction = 1; Attributes = 0x48; Expected = $true }
            @{ Name = 'passes for a disabled forest trust with SID history enabled'
                Direction = 0; Attributes = 0x48; Expected = $true }
            @{ Name = 'passes for an external trust, the flag only applies to forest trusts'
                Direction = 2; Attributes = 0x40; Expected = $true }
            @{ Name = 'passes for an external trust without quarantine (other test)'
                Direction = 2; Attributes = 0x0; Expected = $true }
            @{ Name = 'passes for a quarantined external trust'
                Direction = 2; Attributes = 0x4; Expected = $true }
            @{ Name = 'passes for a trust within the forest'
                Direction = 2; Attributes = 0x20; Expected = $true }
        ) {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(Get-TrustFixture -Partner 'partner.example' -Direction $Direction `
                        -Attributes $Attributes)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $Expected
        }

        It 'reads only the Trusts and Domain categories of the AD state' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain; Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustForestSidHistory

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 3 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Trusts' -and
                $Categories -contains 'Domain'
            }
        }
    }

    Context 'several trust relationships' {
        BeforeEach {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(
                    Get-TrustFixture -Partner 'bad.example' -Attributes 0x48
                    Get-TrustFixture -Partner 'good.example' -Attributes 0x8
                    Get-TrustFixture -Partner 'worse.example' -Direction 3 -Attributes 0x48
                    Get-TrustFixture -Partner 'external.example' -Attributes 0x0
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one forest trust has SID history enabled' {
            Test-MtAnssiAdTrustForestSidHistory | Should -Be $false
        }

        It 'lists only the relaxed forest trusts with their direction and decoded attributes' {
            $null = Test-MtAnssiAdTrustForestSidHistory

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match ('bad\.example \| Outbound \| ' +
                    'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL \(0x48\)') -and
                $text -match ('worse\.example \| Bidirectional \| ' +
                    'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL \(0x48\)') -and
                $text -match 'Found 2 outbound' -and
                $text -notmatch 'good\.example' -and
                $text -notmatch 'external\.example'
            }
        }
    }

    Context 'no trust relationship' {
        It 'passes and says so when the trust list is empty' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain; Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No trust relationship is configured'
            }
        }

        It 'says none was found when no forest trust has SID history enabled' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(Get-TrustFixture -Partner 'good.example' -Attributes 0x8)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No outbound forest trust relationship with SID history enabled'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a trust has no <Property>' -ForEach @(
            @{ Property = 'TrustDirection' }
            @{ Property = 'TrustAttributes' }
        ) {
            $trust = Get-TrustFixture -Partner 'unread.example' -Attributes 0x8
            $trust.$Property = $null
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @($trust, (Get-TrustFixture -Partner 'good.example' -Attributes 0x8))
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 2 trust relationships could not be assessed'
            }
        }

        It 'is skipped when the trust list holds a null entry' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain; Trusts = @($null)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 1 trust relationships could not be assessed'
            }
        }

        It 'does not need the trust type' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(Get-TrustFixture -Partner 'good.example' -Type $null -Attributes 0x8)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $true
        }

        It 'fails and counts the trusts it could not assess when a relaxed trust is found' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(
                    Get-TrustFixture -Partner 'bad.example' -Attributes 0x48
                    Get-TrustFixture -Partner 'unread.example' -Attributes $null
                    $null
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 outbound' -and
                $Result -match '2 of 3 trust relationships could not be assessed' -and
                $Result -match 'bad\.example' -and
                $Result -notmatch 'unread\.example'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdTrustForestSidHistory } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'trust names come from the directory' {
        It 'escapes markdown in the trust partner name' {
            $partner = '[click](https://evil.example)|x'
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $script:rootDomain
                Trusts = @(Get-TrustFixture -Partner $partner -Attributes 0x48)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustForestSidHistory

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'domain that is not the forest root' {
        It 'is skipped, not passed, on a child domain that holds no forest trust' {
            $child = [PSCustomObject]@{ DnsRoot = 'child.contoso.com'; Forest = 'contoso.com' }
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = $child; Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'forest root domain contoso\.com'
            }
        }

        It 'is skipped when the forest root cannot be told from the domain data' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
                Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustForestSidHistory | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'forest root'
            }
        }
    }

    It 'is skipped when the <Collection> collection was not returned' -ForEach @(
        @{ Collection = 'Trusts' }
        @{ Collection = 'Domain' }
    ) {
        $props = [ordered]@{ Domain = $script:rootDomain; Trusts = @() }
        $props[$Collection] = $null
        $state = [PSCustomObject]$props
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

        Test-MtAnssiAdTrustForestSidHistory | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
