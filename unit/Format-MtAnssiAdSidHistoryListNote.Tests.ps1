BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Note {
        param([object] $Privileged)
        InModuleScope Maester -Parameters @{ P = $Privileged } {
            Format-MtAnssiAdSidHistoryListNote -Privileged $P
        }
    }

    function Get-PrivilegedFixture {
        param([string] $Reason = '', [bool] $Complete = $true)
        [PSCustomObject]@{
            Reason = $Reason; Complete = $Complete; ReadNote = 'Read by the pack as X.'
            Unresolved = @(); UnknownPrimaryGroup = 0; Gap = @(); ListObjectGap = ''
        }
    }
}

Describe 'Format-MtAnssiAdSidHistoryListNote' {
    It 'says that the list was compared and names the read when the list is complete' {
        $note = Get-Note -Privileged (Get-PrivilegedFixture)

        $note | Should -Match 'privileged accounts and groups of this domain were compared'
        $note | Should -Match 'Read by the pack as X'
        $note | Should -Not -Match 'incomplete'
    }

    It 'says that the list may be incomplete and what a SID history may then hide' {
        $note = Get-Note -Privileged (Get-PrivilegedFixture -Complete $false)

        $note | Should -Match 'may be incomplete'
        $note | Should -Match 'not found'
    }

    It 'says that the list could not be made, with the reason, and what was checked' {
        $note = Get-Note -Privileged (Get-PrivilegedFixture -Reason 'Groups not returned.')

        $note | Should -Match 'could not be listed'
        $note | Should -Match 'Groups not returned\.'
        $note | Should -Match 'well-known SIDs and domain SIDs with a relative identifier'
        $note | Should -Match 'below 1000'
    }
}
