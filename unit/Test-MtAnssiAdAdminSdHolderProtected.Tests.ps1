BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.087.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdAdminSdHolderProtected {
        InModuleScope Maester { Test-MtAnssiAdAdminSdHolderProtected }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:holderDn = 'CN=AdminSDHolder,CN=System,DC=contoso,DC=com'

    # A descriptor with these control flags (0x9004: self-relative, DACL present, protected).
    function Get-Descriptor {
        param([uint16] $Control = 0x9004)
        $bytes = ConvertTo-BinaryDescriptor -Ace @(@{ Type = 0; Flags = 0; Mask = 0x20
                Sid = 'S-1-5-32-544' })
        [BitConverter]::GetBytes($Control).CopyTo($bytes, 2)
        , $bytes
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses the parameters through GetNewClosure.')]
        param([uint16] $Control = 0x9004, [byte[]] $Raw, [switch] $NoObject,
            [switch] $NoDescriptor)
        $Descriptor = if ($Raw) { , $Raw } else { Get-Descriptor -Control $Control }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ Name = 'contoso' }
            RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                DefaultNamingContext = 'DC=contoso,DC=com'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $rows = @()
        if (-not $NoObject) {
            $attribute = @{ name = @('AdminSDHolder') }
            if (-not $NoDescriptor) { $attribute['nTSecurityDescriptor'] = @(, $Descriptor) }
            $rows = @([PSCustomObject]@{
                    DistinguishedName = $script:holderDn; Attribute = $attribute })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdAdminSdHolderProtected' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when the DACL is protected, as in a default domain' {
            Use-Ad -Control 0x9004

            Test-MtAnssiAdAdminSdHolderProtected | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'does not inherit' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'fails when the DACL is not protected, and names the object and the remedy' {
            Use-Ad -Control 0x8004

            Test-MtAnssiAdAdminSdHolderProtected | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'CN=AdminSDHolder,CN=System,DC=contoso,DC=com' -and
                $Result -match 'DACL_PROTECTED' -and $Result -match 'inherit'
            }
        }

        It 'does not take another control flag for the protected flag' {
            # 0x8EFF sets every flag except SE_DACL_PROTECTED (0x1000).
            Use-Ad -Control 0x8EFF

            Test-MtAnssiAdAdminSdHolderProtected | Should -Be $false
        }

        It 'reads the DACL of AdminSDHolder of the domain, and nothing else' {
            Use-Ad

            $null = Test-MtAnssiAdAdminSdHolderProtected

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:holderDn -and $Scope -eq 'Base' -and
                $BinaryAttribute -contains 'nTSecurityDescriptor' -and
                $SecurityDescriptorFlags -eq 4
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when <Name>' -ForEach @(
            @{ Name = 'the object is not found'; Parameter = @{ NoObject = $true }
                Match = 'not found' }
            @{ Name = 'the descriptor is not returned'; Parameter = @{ NoDescriptor = $true }
                Match = 'security descriptor was not returned' }
            @{ Name = 'the descriptor is shorter than its header'
                Parameter = @{ Raw = [byte[]](1, 0, 4, 0x90) }
                Match = 'fewer than its header' }
            @{ Name = 'the descriptor holds no DACL'
                Parameter = @{ Control = 0x9000 }
                Match = 'holds no DACL' }
            @{ Name = 'the descriptor is not self-relative'
                Parameter = @{ Control = 0x1004 }
                Match = 'not self-relative' }
        ) {
            Use-Ad @Parameter

            Test-MtAnssiAdAdminSdHolderProtected | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match $Match -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped with the error when the object cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Access denied.' }

            Test-MtAnssiAdAdminSdHolderProtected | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Access denied'
            }
        }

        It 'is skipped when the RootDSE does not name the domain' {
            Use-Ad
            $state = [PSCustomObject]@{
                RootDSE = [PSCustomObject]@{ DefaultNamingContext = '' }
                ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' }
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdAdminSdHolderProtected | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdAdminSdHolderProtected | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
