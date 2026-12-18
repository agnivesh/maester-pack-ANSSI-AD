BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.071.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdTrustTgtDelegation {
        InModuleScope Maester { Test-MtAnssiAdTrustTgtDelegation }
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
            [AllowNull()] [object] $Direction = 1,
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

Describe 'Test-MtAnssiAdTrustTgtDelegation' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    # Direction: 0 disabled, 1 inbound, 2 outbound, 3 bidirectional.
    # Attributes: 0x8 FOREST_TRANSITIVE, 0x10 CROSS_ORGANIZATION, 0x200 NO_TGT_DELEGATION,
    # 0x800 ENABLE_TGT_DELEGATION.
    Context 'verdict for a single trust relationship' {
        It '<Name>' -ForEach @(
            @{ Name = 'fails for an inbound trust that allows TGT delegation'
                Direction = 1; Attributes = 0x800; Expected = $false }
            @{ Name = 'fails for a bidirectional trust that allows TGT delegation'
                Direction = 3; Attributes = 0x800; Expected = $false }
            @{ Name = 'fails for a cross-organization forest trust that allows it'
                Direction = 1; Attributes = 0x818; Expected = $false }
            @{ Name = 'fails when the enable flag wins over the no-delegation flag'
                Direction = 1; Attributes = 0xA00; Expected = $false }
            @{ Name = 'passes for an inbound trust without the flag'
                Direction = 1; Attributes = 0x0; Expected = $true }
            @{ Name = 'passes for an inbound trust that denies TGT delegation'
                Direction = 1; Attributes = 0x210; Expected = $true }
            @{ Name = 'passes for an inbound forest trust with unrelated flags'
                Direction = 1; Attributes = 0x18; Expected = $true }
            @{ Name = 'passes for an outbound-only trust that has the flag'
                Direction = 2; Attributes = 0x800; Expected = $true }
            @{ Name = 'passes for an intra-forest trust even when the flag is set'
                Direction = 1; Attributes = 0x820; Expected = $true }
            @{ Name = 'passes for a disabled trust that has the flag'
                Direction = 0; Attributes = 0x800; Expected = $true }
        ) {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'partner.example' -Direction $Direction `
                        -Attributes $Attributes)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $Expected
        }

        It 'reads only the Trusts category of the AD state' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @()
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustTgtDelegation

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
                    Get-TrustFixture -Partner 'bad.example' -Attributes 0x800
                    Get-TrustFixture -Partner 'good.example' -Attributes 0x200
                    Get-TrustFixture -Partner 'worse.example' -Direction 3 -Attributes 0x808
                    Get-TrustFixture -Partner 'outbound.example' -Direction 2 -Attributes 0x800
                    Get-TrustFixture -Partner 'intra.example' -Direction 1 -Attributes 0x820
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        }

        It 'fails when at least one inbound trust allows delegation' {
            Test-MtAnssiAdTrustTgtDelegation | Should -Be $false
        }

        It 'lists only the delegating trusts with their direction and decoded attributes' {
            $null = Test-MtAnssiAdTrustTgtDelegation

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match ('bad\.example \| Inbound \| ' +
                    'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION \(0x800\)') -and
                $text -match ('worse\.example \| Bidirectional \| ' +
                    'FOREST_TRANSITIVE, CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION \(0x808\)') -and
                $text -match 'Found 2 inbound' -and
                $text -notmatch 'good\.example' -and
                $text -notmatch 'outbound\.example' -and
                $text -notmatch 'intra\.example'
            }
        }
    }

    Context 'ordering and display' {
        It 'sorts the trusts by partner name' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(
                    Get-TrustFixture -Partner 'zulu.example' -Attributes 0x800
                    Get-TrustFixture -Partner 'alpha.example' -Attributes 0x800
                    Get-TrustFixture -Partner 'mike.example' -Attributes 0x800
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustTgtDelegation

            Should -Invoke @detail -ParameterFilter {
                $Result.IndexOf('alpha') -lt $Result.IndexOf('mike') -and
                $Result.IndexOf('mike') -lt $Result.IndexOf('zulu')
            }
        }

        It 'shows an unexpected direction value in hexadecimal' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'odd.example' -Direction 0x5 -Attributes 0x800)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match ('odd\.example \| 0x5 \| ' +
                    'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION \(0x800\) \|')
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

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No trust relationship is configured'
            }
        }

        It 'says none was found when no inbound trust allows delegation' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'good.example' -Attributes 0x200)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No inbound trust relationship allowing Kerberos delegation'
            }
        }
    }

    Context 'test cannot run' {
        It 'passes when an intra-forest trust has no TrustDirection' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner 'intra.example' -Direction $null `
                        -Attributes 0x20)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'No inbound trust relationship allowing Kerberos delegation'
            }
        }

        It 'is skipped when a trust has no <Property>' -ForEach @(
            @{ Property = 'TrustDirection' }
            @{ Property = 'TrustAttributes' }
        ) {
            $trust = Get-TrustFixture -Partner 'unread.example' -Attributes 0x200
            $trust.$Property = $null
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @($trust, (Get-TrustFixture -Partner 'good.example' -Attributes 0x200))
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $null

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

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^1 of 1 trust relationships could not be assessed'
            }
        }

        It 'fails and counts the trusts it could not assess when a delegating trust is found' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(
                    Get-TrustFixture -Partner 'bad.example' -Attributes 0x800
                    Get-TrustFixture -Partner 'unread.example' -Direction $null -Attributes 0x800
                    $null
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdTrustTgtDelegation | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Found 1 inbound' -and
                $Result -match '2 of 3 trust relationships could not be assessed' -and
                $Result -match 'bad\.example' -and
                $Result -notmatch 'unread\.example'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdTrustTgtDelegation } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'trust names come from the directory' {
        It 'escapes markdown in the trust partner name' {
            $partner = '[click](https://evil.example)|x'
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Trusts = @(Get-TrustFixture -Partner $partner -Attributes 0x800)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            $null = Test-MtAnssiAdTrustTgtDelegation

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

        Test-MtAnssiAdTrustTgtDelegation | Should -Be $null

        $filter = [scriptblock]::Create(
            "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection'")
        Should -Invoke @detail -ParameterFilter $filter
    }
}
