BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.038.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDomainUpdateRevision {
        InModuleScope Maester { Test-MtAnssiAdDomainUpdateRevision }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:updateDn = 'CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System,DC=contoso,DC=com'

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Revision',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param([AllowNull()] [object] $Revision = '16', [switch] $NoObject)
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
            $attribute = @{}
            if ($null -ne $Revision) { $attribute['revision'] = @([string]$Revision) }
            $rows = @([PSCustomObject]@{
                    DistinguishedName = $script:updateDn; Attribute = $attribute })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDomainUpdateRevision' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'fails at revision 15, the revision that grants Key Admins too much' {
            Use-Ad -Revision 15

            Test-MtAnssiAdDomainUpdateRevision | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'revision 15' -and $Result -match '16' -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'passes at revision <Revision>' -ForEach @(
            @{ Revision = 16 }
            @{ Revision = 17 }
            @{ Revision = 10 }
            @{ Revision = 9 }
        ) {
            Use-Ad -Revision $Revision

            Test-MtAnssiAdDomainUpdateRevision | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match "revision $Revision\b" }
        }

        It 'reads the revision of the domain preparation object of the domain' {
            Use-Ad

            $null = Test-MtAnssiAdDomainUpdateRevision

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq $script:updateDn -and $Attribute -contains 'revision'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the revision is <Name>' -ForEach @(
            @{ Name = 'missing'; Revision = $null }
            @{ Name = 'not a number'; Revision = 'x15' }
            @{ Name = 'empty'; Revision = '' }
        ) {
            Use-Ad -Revision $Revision

            Test-MtAnssiAdDomainUpdateRevision | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'revision' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped when the object is not found' {
            Use-Ad -NoObject

            Test-MtAnssiAdDomainUpdateRevision | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped with the error when the object cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'No such object.' }

            Test-MtAnssiAdDomainUpdateRevision | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'No such object'
            }
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDomainUpdateRevision | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
