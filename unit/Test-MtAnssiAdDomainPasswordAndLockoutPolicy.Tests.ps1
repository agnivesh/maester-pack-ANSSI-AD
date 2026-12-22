BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.114.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDomainPasswordAndLockoutPolicy {
        InModuleScope Maester { Test-MtAnssiAdDomainPasswordAndLockoutPolicy }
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

    function Get-DomainPolicyRow {
        param(
            [object] $Threshold = '5',
            [object] $MinLength = '15',
            [object] $Duration = '-18000000000',
            [object] $Window = '-18000000000'
        )
        $attrs = @{}
        if ($null -ne $Threshold) { $attrs['lockoutThreshold'] = @($Threshold) }
        if ($null -ne $MinLength) { $attrs['minPwdLength'] = @($MinLength) }
        if ($null -ne $Duration) { $attrs['lockoutDuration'] = @($Duration) }
        if ($null -ne $Window) { $attrs['lockOutObservationWindow'] = @($Window) }
        return [PSCustomObject]@{ DistinguishedName = 'DC=contoso,DC=com'; Attribute = $attrs }
    }

    function Use-Policy {
        param(
            [AllowNull()] [object[]] $Row = @(Get-DomainPolicyRow),
            [AllowNull()] [object] $Domain = [PSCustomObject]@{ DnsRoot = 'contoso.com' },
            [AllowNull()] [object] $Evidence = $script:evidence
        )
        $script:mockState = [PSCustomObject]@{ Domain = $Domain; ProtocolEvidence = $Evidence }
        $script:mockRows = $Row
        Mock Get-MtADDomainState -ModuleName Maester -MockWith { $script:mockState }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { $script:mockRows }
    }
}

Describe 'Test-MtAnssiAdDomainPasswordAndLockoutPolicy' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scan_er' }
    }

    Context 'compliant policies' {
        It 'passes at boundary values (5 and 15) and reports all four attributes' {
            Use-Policy -Domain ([PSCustomObject]@{ DnsRoot = 'con_toso.com' })

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeTrue
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'con\\_toso\.com' -and
                $Result -match 'lockoutThreshold=5' -and
                $Result -match 'minPwdLength=15' -and
                $Result -match 'lockoutDuration=30 minutes' -and
                $Result -match 'lockOutObservationWindow=30 minutes' -and
                $Result -match 'read by the pack as CONTOSO\\\\scan\\_er from dc1\.contoso\.com'
            }
        }

        It 'passes at stricter values (3 and 16)' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '3' -MinLength '16')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeTrue
        }

        It 'notes manual unlock DoS risk when lockoutDuration is Int64.MinValue' {
            Use-Policy -Row @(Get-DomainPolicyRow -Duration ([long]::MinValue.ToString()) `
                    -Window '0')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeTrue
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'lockoutDuration=Manual unlock' -and
                $Result -match 'lockOutObservationWindow=Not read' -and
                $Result -match 'administrator unlock'
            }
        }
    }

    Context 'non-compliant policies' {
        It 'fails on AD defaults (0 and 7) and flags both' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '0' -MinLength '7')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'lockoutThreshold is 0' -and
                $Result -match 'minPwdLength is 7'
            }
        }

        It 'omits manual unlock DoS note when threshold is 0 and duration is Int64.MinValue' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '0' `
                    -Duration ([long]::MinValue.ToString()))

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'lockoutThreshold is 0' -and
                $Result -match 'lockoutDuration=Manual unlock' -and
                $Result -notmatch 'administrator unlock'
            }
        }

        It 'fails when lockoutThreshold is 0 only' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '0' -MinLength '15')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'lockoutThreshold is 0' -and
                $Result -notmatch 'minPwdLength is'
            }
        }

        It 'fails when lockoutThreshold exceeds 5 (6)' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '6' -MinLength '15')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'lockoutThreshold is 6'
            }
        }

        It 'fails when minPwdLength is below 15 (14)' {
            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '5' -MinLength '14')

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'minPwdLength is 14' -and
                $Result -notmatch 'lockoutThreshold is'
            }
        }
    }

    Context 'fail-closed skips' {
        It 'skips when <Name> is missing' -ForEach @(
            @{ Name = 'Domain'; Domain = $null; Evidence = $script:evidence }
            @{ Name = 'ProtocolEvidence'; Domain = [PSCustomObject]@{ DnsRoot = 'c.com' }
                Evidence = $null }
        ) {
            Use-Policy -Domain $Domain -Evidence $Evidence

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match $Name
            }
        }

        It 'skips when LDAP search throws' {
            Use-Policy
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'LDAP bind failed' -and
                $SkippedCustomReason -match 'CONTOSO\\\\scan\\_er'
            }
        }

        It 'skips when no domain root row is returned' {
            Use-Policy -Row @()

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'CONTOSO\\\\scan\\_er'
            }
        }

        It 'skips when <Attr> is <Label>' -ForEach @(
            @{ Attr = 'lockoutThreshold'; Label = 'missing'; Val = $null }
            @{ Attr = 'lockoutThreshold'; Label = 'empty'; Val = '' }
            @{ Attr = 'lockoutThreshold'; Label = 'non-numeric'; Val = 'abc' }
            @{ Attr = 'lockoutThreshold'; Label = 'multi-valued'; Val = @('3', '5') }
            @{ Attr = 'minPwdLength'; Label = 'missing'; Val = $null }
            @{ Attr = 'minPwdLength'; Label = 'non-numeric'; Val = 'xyz' }
            @{ Attr = 'minPwdLength'; Label = 'multi-valued'; Val = @('14', '15') }
        ) {
            $row = Get-DomainPolicyRow
            if ($null -eq $Val) {
                $row.Attribute.Remove($Attr)
            } else {
                $row.Attribute[$Attr] = @($Val)
            }
            Use-Policy -Row @($row)

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match $Attr
            }
        }
    }

    Context 'credential note and query contract' {
        It 'includes CredentialNote on pass, fail, and skip when ADCredential is set' {
            Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = 'cred' } }

            Use-Policy
            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeTrue
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'cannot use it and reads as'
            }

            Use-Policy -Row @(Get-DomainPolicyRow -Threshold '0' -MinLength '7')
            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeFalse
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 2 -Exactly `
                -ParameterFilter { $Result -match 'cannot use it and reads as' }

            Use-Policy -Row @()
            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeNullOrEmpty
            Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SkippedCustomReason -match 'cannot use it and reads as' }
        }

        It 'requests Domain category and queries all four attributes with Base scope' {
            Use-Policy

            Test-MtAnssiAdDomainPasswordAndLockoutPolicy | Should -BeTrue
            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                    $Categories.Count -eq 1 -and $Categories[0] -eq 'Domain'
                }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                    $Scope -eq 'Base' -and
                    $Filter -eq '(objectClass=domainDNS)' -and
                    $Attribute -contains 'lockoutThreshold' -and
                    $Attribute -contains 'minPwdLength' -and
                    $Attribute -contains 'lockoutDuration' -and
                    $Attribute -contains 'lockOutObservationWindow'
                }
        }
    }
}
