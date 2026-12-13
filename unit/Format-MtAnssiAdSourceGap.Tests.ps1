BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/helpers/Format-MtAnssiAdSourceGap.ps1"
}

Describe 'Format-MtAnssiAdSourceGap' {
    It 'returns an empty string when <Label>' -ForEach @(
        @{ Label = 'both lists are empty'; Value = @() }
        @{ Label = 'both lists are null'; Value = $null }
    ) {
        InModuleScope Maester -Parameters @{ Value = $Value } {
            Format-MtAnssiAdSourceGap -Kind 'things' -OnlyPack $Value -OnlyMaester $Value
        } | Should -BeExactly ''
    }

    It 'names the objects of each source, escaped' {
        InModuleScope Maester {
            Format-MtAnssiAdSourceGap -Kind 'things' -OnlyPack 'a_1', 'b' -OnlyMaester 'c|d'
        } | Should -BeExactly ("Only the pack's own search, not Maester, found 2 things: " +
            "a\_1, b. Only Maester, not the pack's own search, found 1 things: c\|d.")
    }

    It 'shows ten names and counts the rest' -ForEach @(
        @{ Count = 10; Expected = 'n10\.$' }, @{ Count = 12; Expected = 'n10 and 2 more\.$' }
    ) {
        InModuleScope Maester -Parameters @{ Count = $Count } {
            Format-MtAnssiAdSourceGap -Kind 'things' -OnlyPack @(1..$Count | ForEach-Object {
                    "n$_" }) -OnlyMaester @()
        } | Should -Match $Expected
    }
}
