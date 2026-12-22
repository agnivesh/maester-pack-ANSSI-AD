BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.012.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDisplaySpecifierScript {
        InModuleScope Maester { Test-MtAnssiAdDisplaySpecifierScript }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # A display specifier as the pack's search returns it.
    function Get-Specifier {
        param([string] $Name = 'user-Display', [string[]] $Admin = @())
        $attribute = @{ name = @($Name); objectClass = @('top', 'displaySpecifier') }
        if ($Admin.Count -gt 0) { $attribute['adminContextMenu'] = $Admin }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=409,CN=DisplaySpecifiers,CN=Configuration,DC=x"
            Attribute         = $attribute
        }
    }

    # An object below CN=DisplaySpecifiers that is no display specifier, or hides its class.
    function Get-OtherObject {
        param([string[]] $Class = @())
        $attribute = @{ name = @('409') }
        if ($Class) { $attribute['objectClass'] = $Class }
        [PSCustomObject]@{
            DistinguishedName = 'CN=409,CN=DisplaySpecifiers,CN=Configuration,DC=x'
            Attribute         = $attribute
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Specifier',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([object[]] $Specifier = @(Get-Specifier), [string] $DsHeuristics = '0',
            [switch] $NoConfiguration)
        $state = [PSCustomObject]@{
            Domain            = [PSCustomObject]@{
                DnsRoot = 'contoso.com'; Forest = 'contoso.com'; NetBIOSName = 'CONTOSO'
            }
            DomainControllers = @(
                [PSCustomObject]@{ Name = 'DC1'; DnsHostName = 'dc1.contoso.com' })
            Configuration     = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            RootDSE           = [PSCustomObject]@{
                ConfigurationNamingContext = 'CN=Configuration,DC=x'
            }
            ProtocolEvidence  = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Specifier }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDisplaySpecifierScript' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when no display specifier runs a program from a file share' {
            Use-Ad -Specifier @((Get-Specifier), (Get-Specifier -Name 'group-Display'))

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match ('^None of the 2 display specifiers runs a program from a file ' +
                    'server outside SYSVOL\.') -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'passes but lists the entries that run a program from SYSVOL' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\contoso.com\SYSVOL\a.cmd')

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '1 context menu entries run one from SYSVOL or NETLOGON' -and
                $text -match 'user-Display \(409\) \| adminContextMenu \|'
            }
        }

        It 'fails when a display specifier runs a program from a file server outside SYSVOL' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\fs1\tools\a.vbs')

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^1 context menu entries of the display specifiers run a' -and
                $text -match 'adminContextMenu \| fs1toolsa\.vbs \| File server' -and
                $text -match 'read by the pack as CONTOSOreader'
            }
        }
    }

    Context 'servers of SYSVOL' {
        It 'passes for SYSVOL on <Server>, a server of the domain' -ForEach @(
            @{ Server = 'contoso.com' }
            @{ Server = 'CONTOSO' }
            @{ Server = 'dc1.contoso.com' }
            @{ Server = 'DC1' }
        ) {
            Use-Ad -Specifier @(Get-Specifier -Admin "1,&A,\\$Server\SYSVOL\a.cmd")

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $true
        }

        It 'fails for a SYSVOL share on a server that is not of the domain' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\evil\SYSVOL\contoso.com\a.vbs')

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $false
        }

        It 'reads the domain and the domain controllers' {
            Use-Ad

            $null = Test-MtAnssiAdDisplaySpecifierScript

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Categories -contains 'Domain' -and
                $Categories -contains 'DomainControllers' -and
                $Categories -contains 'Configuration'
            }
        }
    }

    Context 'result text' {
        It 'lists file server entries before SYSVOL ones, then by specifier' {
            Use-Ad -Specifier @(
                Get-Specifier -Name 'zz-Display' -Admin '1,&A,\\fs1\tools\z.vbs'
                Get-Specifier -Name 'aa-Display' -Admin '1,&A,\\contoso.com\NETLOGON\a.cmd'
                Get-Specifier -Name 'mm-Display' -Admin '1,&A,\\fs2\tools\m.vbs'
            )

            $null = Test-MtAnssiAdDisplaySpecifierScript

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^2 context menu entries' -and
                $text -match ('(?s)mm-Display \(409\).*File server.*zz-Display \(409\).*' +
                    'File server.*aa-Display \(409\).*SYSVOL')
            }
        }

        It 'escapes markdown in a program path' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\fs1\[click](https://evil.example)|x')

            $null = Test-MtAnssiAdDisplaySpecifierScript

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'objects that may have been missed' {
        It 'passes and does not count the language containers' {
            Use-Ad -Specifier @((Get-OtherObject -Class 'top', 'container'), (Get-Specifier))

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 1 display specifiers' -and
                $Result -notmatch 'Not assessed' -and $Result -notmatch 'dSHeuristics'
            }
        }

        It '<Verb> when an object hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Menu = @(); Expected = $null }
            @{ Verb = 'fails'; Menu = @('1,&A,\\fs1\tools\a.vbs'); Expected = $false }
        ) {
            Use-Ad -Specifier @((Get-OtherObject), (Get-Specifier -Admin $Menu))

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 1 objects that hide their ' +
                    'class from the identity and may be display specifiers\. The display')
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Menu = @(); Expected = $null }
            @{ Verb = 'fails'; Menu = @('1,&A,\\fs1\tools\a.vbs'); Expected = $false }
        ) {
            Use-Ad -Specifier @(Get-Specifier -Admin $Menu) -DsHeuristics '001'

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdDisplaySpecifierScript | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'List Object mode' }
        }
    }

    Context 'data read' {
        It 'reads the display specifiers of the configuration partition' {
            Use-Ad

            $null = Test-MtAnssiAdDisplaySpecifierScript

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq 'CN=DisplaySpecifiers,CN=Configuration,DC=x' -and
                $Filter -eq '(objectClass=*)' -and $Attribute -contains 'objectClass' -and
                $Attribute -contains 'adminContextMenu' -and
                $Attribute -contains 'shellContextMenu' -and $Attribute -contains 'name'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when no display specifier is found' {
            Use-Ad -Specifier @()

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'found no display specifiers' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped with the error when the display specifiers cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'were not assessed' -and
                $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'is skipped when the RootDSE names no configuration partition' {
            Use-Ad
            $state = [PSCustomObject]@{
                Domain            = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
                DomainControllers = @([PSCustomObject]@{ Name = 'DC1' })
                RootDSE           = [PSCustomObject]@{ ConfigurationNamingContext = '' }
                ProtocolEvidence  = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'does not name the naming context'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when the domain controllers were not read' {
            Use-Ad
            $state = [PSCustomObject]@{
                Domain            = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
                DomainControllers = @()
                RootDSE           = [PSCustomObject]@{ ConfigurationNamingContext = 'CN=C' }
                ProtocolEvidence  = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'DomainControllers'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDisplaySpecifierScript | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }
}
