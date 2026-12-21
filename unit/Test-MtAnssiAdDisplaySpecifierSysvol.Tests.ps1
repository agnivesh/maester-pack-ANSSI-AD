BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.090.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDisplaySpecifierSysvol {
        InModuleScope Maester { Test-MtAnssiAdDisplaySpecifierSysvol }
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
            Configuration    = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            RootDSE          = [PSCustomObject]@{
                ConfigurationNamingContext = 'CN=Configuration,DC=x'
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'; DefaultNamingContext = 'DC=x'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Specifier }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDisplaySpecifierSysvol' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when no display specifier points to SYSVOL or NETLOGON' {
            Use-Ad -Specifier @((Get-Specifier),
                (Get-Specifier -Name 'group-Display' -Admin '1,&A,{62AE1F9A-126A-11D0-A14B}'))

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 2 display specifiers' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -notmatch 'Not assessed'
            }
        }

        It 'passes when a program is on another file share, which ANSSI-AD-012 judges' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\fs1\tools\a.vbs')

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $true
        }

        It 'fails for <Share> on <Server>' -ForEach @(
            @{ Server = 'contoso.com'; Share = 'SYSVOL' }
            @{ Server = 'dc1'; Share = 'NETLOGON' }
            @{ Server = 'other.example'; Share = 'SYSVOL' }
        ) {
            Use-Ad -Specifier @(Get-Specifier -Admin "1,&A,\\$Server\$Share\a.cmd")

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $text = $Result -replace '\\', ''
                $text -match '^1 context menu entries of the display specifiers point to a ' -and
                $text -match 'user-Display \(409\) \| adminContextMenu \|' -and
                $text -match 'read by the pack as CONTOSOreader'
            }
        }

        It 'fails for a command with a SYSVOL path and a path on another share' {
            Use-Ad -Specifier @(
                Get-Specifier -Admin '1,&A,cmd /c \\dc1\SYSVOL\a.cmd & \\fs1\tools\b.cmd')

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match '^1 context menu entries' }
        }

        It 'counts a share that may take arguments as not assessed' {
            Use-Ad -Specifier @(Get-Specifier -Admin '1,&A,\\dc1\SYSVOL tools\a.cmd')

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Not assessed: 1 context menu entries'
            }
        }

        It 'fails and counts the entries that were not assessed' {
            Use-Ad -Specifier @(
                Get-Specifier -Admin '1,&A,\\dc1\SYSVOL\a.cmd'
                Get-Specifier -Name 'b-Display' -Admin '1,&A,\\dc1\SYSVOL tools\a.cmd'
            )

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 context menu entries' -and
                $Result -match 'Not assessed: 1 context menu entries'
            }
        }
    }

    Context 'objects that may have been missed' {
        It 'does not count the language containers' {
            Use-Ad -Specifier @((Get-OtherObject -Class 'top', 'container'), (Get-Specifier))

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 1 display specifiers' -and
                $Result -notmatch 'Not assessed'
            }
        }

        It '<Verb> when an object hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; Menu = @(); Expected = $null }
            @{ Verb = 'fails'; Menu = @('1,&A,\\dc1\SYSVOL\a.cmd'); Expected = $false }
        ) {
            Use-Ad -Specifier @((Get-OtherObject), (Get-Specifier -Admin $Menu))

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('Not assessed: 1 objects that hide their ' +
                    'class from the identity and may be display specifiers\.')
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Menu = @(); Expected = $null }
            @{ Verb = 'fails'; Menu = @('1,&A,\\dc1\SYSVOL\a.cmd'); Expected = $false }
        ) {
            Use-Ad -Specifier @(Get-Specifier -Admin $Menu) -DsHeuristics '001'

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }
    }

    Context 'data read' {
        It 'reads the display specifiers of the configuration partition' {
            Use-Ad

            $null = Test-MtAnssiAdDisplaySpecifierSysvol

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq 'CN=DisplaySpecifiers,CN=Configuration,DC=x' -and
                $Filter -eq '(objectClass=*)' -and $Attribute -contains 'adminContextMenu' -and
                $Attribute -contains 'shellContextMenu' -and $Attribute -contains 'objectClass'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when no display specifier is found' {
            Use-Ad -Specifier @()

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'found no display specifiers'
            }
        }

        It 'is skipped with the error when the display specifiers cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'is skipped when the RootDSE names no configuration partition' {
            Use-Ad
            $state = [PSCustomObject]@{
                RootDSE          = [PSCustomObject]@{ ConfigurationNamingContext = '' }
                ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'does not name the naming context'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDisplaySpecifierSysvol | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }
}
