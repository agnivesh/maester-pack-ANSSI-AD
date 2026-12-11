BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.074.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDomainSmartCardPasswordExpiration {
        InModuleScope Maester { Test-MtAnssiAdDomainSmartCardPasswordExpiration }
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
    $script:attribute = 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts'

    # The domain root as the pack's own search returns it; a value of $null leaves the key out.
    function Get-RootRow {
        param([object] $Level = '7', [object] $Expire = 'TRUE')
        $values = @{}
        if ($null -ne $Level) { $values['msDS-Behavior-Version'] = @($Level) }
        if ($null -ne $Expire) { $values[$script:attribute] = @($Expire) }
        [PSCustomObject]@{ DistinguishedName = 'DC=contoso,DC=com'; Attribute = $values }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Row = @(Get-RootRow),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
        )
        $state = [PSCustomObject]@{ Domain = $Domain; ProtocolEvidence = $script:evidence }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDomainSmartCardPasswordExpiration' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scan_er' }
    }

    Context 'verdict' {
        It 'passes when the attribute is TRUE' {
            Use-Ad

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -Be $true
        }

        It 'passes at the level <Level>' -ForEach @(@{ Level = '7' }, @{ Level = '10' }) {
            Use-Ad -Row @(Get-RootRow -Level $Level)

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -Be $true
        }

        It 'fails when the attribute is FALSE' {
            Use-Ad -Row @(Get-RootRow -Expire 'FALSE')

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -Be $false
        }

        It 'fails when the attribute is not set' {
            Use-Ad -Row @(Get-RootRow -Expire $null)

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -Be $false
        }

        It 'fails for a value that is not TRUE' {
            Use-Ad -Row @(Get-RootRow -Expire 'yes')

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -Be $false
        }
    }

    Context 'result text' {
        It 'names the domain and the identity that read it when the attribute is TRUE' {
            Use-Ad -Domain ([PSCustomObject]@{ DnsRoot = 'con_toso.com' })

            Test-MtAnssiAdDomainSmartCardPasswordExpiration

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'is TRUE on the root of the domain con\\_toso\.com' -and
                $Result -match 'read by the pack as CONTOSO\\\\scan\\_er from dc1\.contoso\.com'
            }
        }

        It 'says <Text> when the attribute is <Label>' -ForEach @(
            @{ Label = 'FALSE'; Value = 'FALSE'; Text = 'is FALSE' }
            @{ Label = 'missing'; Value = $null; Text = 'is not set' }
            @{ Label = 'another value'; Value = 'yes'; Text = 'is not TRUE' }
        ) {
            Use-Ad -Row @(Get-RootRow -Expire $Value)

            Test-MtAnssiAdDomainSmartCardPasswordExpiration

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "OnlyAccounts $Text on the root" -and
                $Result -match 'not rotated automatically'
            }
        }
    }

    Context 'data requested' {
        It 'reads the two attributes of the domain root only' {
            Use-Ad

            Test-MtAnssiAdDomainSmartCardPasswordExpiration

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Scope -eq 'Base' -and $Filter -eq '(objectClass=domainDNS)' -and
                -not $SearchBase -and $Evidence -eq $script:evidence -and
                ($Attribute -join ',') -eq "msDS-Behavior-Version,$script:attribute"
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped below Windows Server 2016, even when the attribute is not set' {
            Use-Ad -Row @(Get-RootRow -Level '6' -Expire $null)

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'level is 6' -and
                $SkippedCustomReason -match 'ANSSI-AD-017'
            }
        }

        It 'is skipped when the functional level is <Label>' -ForEach @(
            @{ Label = 'not read'; Level = $null }
            @{ Label = 'not a number'; Level = 'seven' }
        ) {
            Use-Ad -Row @(Get-RootRow -Level $Level)

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'functional level of the domain was not read'
            }
        }

        It 'is skipped when Maester returned no domain' {
            Use-Ad -Domain $null

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Domain not returned'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Server down.' }

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'not assessed: the pack could not read them as ' -and
                $SkippedCustomReason -match 'Server down\.'
            }
        }

        It 'is skipped when the read returns no domain root' {
            Use-Ad -Row @()

            Test-MtAnssiAdDomainSmartCardPasswordExpiration | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'received no entry'
            }
        }
    }
}
