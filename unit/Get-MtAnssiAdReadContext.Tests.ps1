BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:state = [PSCustomObject]@{
        ProtocolEvidence = [PSCustomObject]@{
            ResolvedServer = 'dc1_x.contoso.com'; TlsMode = 'Ldaps'
        }
    }

    function Get-Context {
        InModuleScope Maester -Parameters @{ State = $script:state } {
            param($State)
            Get-MtAnssiAdReadContext -State $State
        }
    }

    function Format-Failure {
        param([object] $ErrorRecord)
        InModuleScope Maester -Parameters @{ Record = $ErrorRecord } {
            param($Record)
            Format-MtAnssiAdReadFailure -Subject 'Group accounts' -ErrorRecord $Record `
                -SafeIdentity 'CONTOSO\\a\_b'
        }
    }

    function New-ErrorRecord {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string] $Message)
        try { throw $Message } catch { $_ }
    }
}

Describe 'Get-MtAnssiAdReadContext' {
    BeforeEach {
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\a_b' }
        Mock Get-MtSession -ModuleName Maester -MockWith {
            [PSCustomObject]@{ ADCredential = $null }
        }
    }

    It 'names the identity, the domain controller and the TLS mode, escaped for markdown' {
        $context = Get-Context

        $context.Identity | Should -Be 'CONTOSO\a_b'
        $context.SafeIdentity | Should -Be 'CONTOSO\\a\_b'
        $context.Server | Should -Be 'dc1\_x.contoso.com'
        $context.TlsMode | Should -Be 'Ldaps'
    }

    It 'says nothing about a credential when Maester was given none' {
        (Get-Context).CredentialNote | Should -Be ''
    }

    It 'says the pack cannot use the credential Maester was given' {
        Mock Get-MtSession -ModuleName Maester -MockWith {
            [PSCustomObject]@{ ADCredential = '<redacted>' }
        }

        (Get-Context).CredentialNote | Should -Be (
            " Maester's own connection uses the credential it was given; the pack cannot use " +
            'it and reads as CONTOSO\\a\_b, whose read access can differ.')
    }
}

Describe 'Format-MtAnssiAdReadFailure' {
    It 'names what was not assessed, the identity and the error on one line' {
        Format-Failure -ErrorRecord (New-ErrorRecord "The LDAP server`n   is unavailable.") |
            Should -Be ('Group accounts were not assessed: the pack could not read them as ' +
                'CONTOSO\\a\_b. The LDAP server is unavailable.')
    }

    It 'cuts a long error to 300 characters' {
        $failure = Format-Failure -ErrorRecord (New-ErrorRecord ('x' * 400))

        $failure | Should -Match 'x{300}\.\.\.$'
        $failure | Should -Not -Match 'x{301}'
    }

    It 'says so when the error has no message' {
        Format-Failure -ErrorRecord (New-ErrorRecord ' ') |
            Should -Match 'The error gave no message\.$'
    }

    It 'escapes markdown in the error' {
        Format-Failure -ErrorRecord (New-ErrorRecord 'bad *name*') |
            Should -Match 'bad \\\*name\\\*'
    }
}
