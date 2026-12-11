BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Format-Note {
        param([string] $Ending = '')
        $context = [PSCustomObject]@{
            SafeIdentity   = 'CONTOSO\\a\_b'
            Server         = 'dc1\_x.contoso.com'
            TlsMode        = 'Ldaps'
            CredentialNote = $Ending
        }
        InModuleScope Maester -Parameters @{ Context = $context } {
            param($Context)
            Format-MtAnssiAdReadNote -Subject 'The groups' -Context $Context
        }
    }
}

Describe 'Format-MtAnssiAdReadNote' {
    It 'names what was read, the identity, the domain controller and the TLS mode' {
        Format-Note | Should -Be (
            'The groups were read by the pack as CONTOSO\\a\_b from dc1\_x.contoso.com over ' +
            "Ldaps, the domain controller and TLS mode of Maester's connection.")
    }

    It 'ends with the note about the credential Maester was given' {
        Format-Note -Ending ' The pack cannot use it.' |
            Should -Match "Maester's connection\. The pack cannot use it\.$"
    }
}
