BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Account {
        param([string] $Name = 'g1$', [string] $Type = 'gMSA', [string] $Source = 'Both',
            [AllowNull()] [object] $Enabled = $true, [bool] $PasswordRead = $true)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,DC=contoso,DC=com"; Name = $Name; Type = $Type
            Source = $Source; Enabled = $Enabled; PasswordRead = $PasswordRead
        }
    }

    function Get-Gap {
        param([object[]] $Account = @(), [string] $Reason = '', [string] $GapText = '',
            [string] $NoteText = '')
        $parameters = @{ Account = $Account; Reason = $Reason; GapText = $GapText
            NoteText = $NoteText }
        InModuleScope Maester -Parameters $parameters {
            param($Account, $Reason, $GapText, $NoteText)
            $read = [PSCustomObject]@{ Reason = $Reason; Note = 'Read by the pack.' }
            $listObject = [PSCustomObject]@{ Gap = $GapText; Note = $NoteText }
            Get-MtAnssiAdManagedAccountGap -Account $Account -Read $read -ListObject $listObject
        }
    }
}

Describe 'Get-MtAnssiAdManagedAccountGap' {
    It 'has no gap and no unread account when everything was read' {
        $gap = Get-Gap -Account @(Get-Account)

        $gap.Gap | Should -BeNullOrEmpty
        @($gap.Unread).Count | Should -Be 0
        $gap.Note | Should -Match 'Read by the pack\.'
    }

    It 'counts an enabled account without an enabled state or a password date as unread' {
        $gap = Get-Gap -Account @(
            (Get-Account -Name 'a$' -Enabled $null)
            (Get-Account -Name 'b$' -PasswordRead $false)
            (Get-Account -Name 'c$')
        )

        @($gap.Unread.Name) | Should -Be @('a$', 'b$')
        $gap.Gap | Should -Match '^2 of 3 managed service accounts could not be assessed'
        $gap.Gap | Should -Match 'a\$, b\$'
    }

    It 'does not count a disabled account whose password date was not read' {
        $gap = Get-Gap -Account @(Get-Account -Enabled $false -PasswordRead $false)

        @($gap.Unread).Count | Should -Be 0
        $gap.Gap | Should -BeNullOrEmpty
    }

    It 'makes a failed search a gap that names the reason' {
        $gap = Get-Gap -Account @(Get-Account) -Reason 'The search failed: bind.'

        $gap.Gap | Should -Match 'The search failed: bind\.'
        $gap.Gap | Should -Match 'standalone and delegated'
    }

    It 'carries the List Object gap and note' {
        $gap = Get-Gap -GapText 'List Object mode is on.' -NoteText 'No dSHeuristics.'

        $gap.Gap | Should -Match 'List Object mode is on\.'
        $gap.Note | Should -Match 'No dSHeuristics\.'
    }

    It 'names what only one source found' {
        $gap = Get-Gap -Account @(
            (Get-Account -Name 'p$' -Source 'Pack')
            (Get-Account -Name 'u$' -Source 'Pack' -Type 'Unknown')
            (Get-Account -Name 'q$' -Source 'Pack' -Type 'MSA')
            (Get-Account -Name 'm$' -Source 'Maester')
        )

        $gap.Note | Should -Match "Only the pack's own search, not Maester, found 2 [^:]*: p\$, u\$"
        $gap.Note | Should -Match "Only Maester, not the pack's own search, found 1 [^:]*: m"
        $gap.Note | Should -Not -Match 'q\$'
    }

    It 'names no source gap when the search failed' {
        $gap = Get-Gap -Account @(Get-Account -Name 'm$' -Source 'Maester') -Reason 'Failed.'

        $gap.Note | Should -Not -Match 'Only Maester'
    }
}
