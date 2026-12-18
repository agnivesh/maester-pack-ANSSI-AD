BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Advice {
        param([AllowEmptyCollection()] [string[]] $Control)
        InModuleScope Maester -Parameters @{ Control = $Control } {
            param($Control)
            Format-MtAnssiAdDmsaAdvice -Control $Control
        }
    }
}

Describe 'Format-MtAnssiAdDmsaAdvice' {
    It 'tells a delegation of "create all child objects" to name classes' {
        $text = Get-Advice -Control 'CreateAnyChild'

        $text | Should -Match '^- CreateAnyChild: creating all child objects includes dMSAs'
        $text | Should -Match 'computer, user or group'
    }

    It 'gives one line for each kind of right, once, in a fixed order' {
        $text = Get-Advice -Control 'Owner', 'CreateAnyChild', 'Owner', 'WriteDmsaLink'

        ($text -split "`n").Count | Should -Be 3
        $text | Should -Match '(?s)CreateAnyChild.*Owner.*WriteDmsaLink'
    }

    It 'gives nothing for no right, or for a right it does not know' {
        Get-Advice -Control @() | Should -BeNullOrEmpty
        Get-Advice -Control 'Unknown' | Should -BeNullOrEmpty
    }
}
