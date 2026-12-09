BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Format-MtAnssiAdDate' {
    It 'formats a date as yyyy-MM-dd' {
        InModuleScope Maester {
            Format-MtAnssiAdDate -Date ([datetime]'2026-10-02T23:59:59') | Should -Be '2026-10-02'
        }
    }

    It 'uses the Gregorian calendar whatever the culture of the runner' {
        InModuleScope Maester {
            $culture = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = 'th-TH'
                Format-MtAnssiAdDate -Date ([datetime]'2026-10-02') | Should -Be '2026-10-02'
            } finally {
                [cultureinfo]::CurrentCulture = $culture
            }
        }
    }

    It 'returns Never for a null date' {
        InModuleScope Maester {
            Format-MtAnssiAdDate -Date $null | Should -Be 'Never'
        }
    }

    It 'returns the given text for a null date' {
        InModuleScope Maester {
            Format-MtAnssiAdDate -Date $null -NullText 'n/a' | Should -Be 'n/a'
        }
    }

    It 'accepts the date as a positional argument' {
        InModuleScope Maester {
            Format-MtAnssiAdDate ([datetime]'2020-01-05') | Should -Be '2020-01-05'
        }
    }
}
