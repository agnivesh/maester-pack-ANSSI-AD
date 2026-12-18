BeforeDiscovery {
    $root = Split-Path -Path $PSScriptRoot
    $script:packTests = @(
        Get-ChildItem -Path (Join-Path $root 'pack/tests') -Filter 'Test.MP.ANSSI.*.ps1' |
            ForEach-Object {
                $raw = Get-Content -LiteralPath $_.FullName -Raw
                $title = [regex]::Match($raw, "Title = '([^']+)'").Groups[1].Value
                $linkMatch = [regex]::Match($raw, '(?m)^\s*\.LINK\s*\r?\n\s*(\S+)')
                $link = if ($linkMatch.Success) { $linkMatch.Groups[1].Value } else { '' }
                @{
                    Id    = $_.BaseName -replace '^Test\.', ''
                    Title = $title
                    Link  = $link
                }
            }
    )
}

BeforeAll {
    $root = Split-Path -Path $PSScriptRoot
    $script:rows = @(Import-Csv -LiteralPath (Join-Path $root 'COVERAGE.csv'))
    $script:knownTests = @(
        Get-ChildItem -Path (Join-Path $root 'pack/tests') -Filter 'Test.MP.ANSSI.*.ps1' |
            ForEach-Object { $_.BaseName -replace '^Test\.', '' }
    )
    $suitePath = Join-Path $root 'pack/tests/suite.json'
    $suite = Get-Content -LiteralPath $suitePath -Raw | ConvertFrom-Json
    $script:helpUrlTemplate = $suite.HelpUrlTemplate
}

Describe 'COVERAGE.csv' {
    It 'has the expected columns' {
        $rows[0].PSObject.Properties.Name | Should -Be @(
            'Number', 'ANSSI ID', 'ANSSI title', 'ANSSI level', 'Pack test', 'Pack test title',
            'Coverage', 'Notes')
    }

    It 'has one row per ANSSI checkpoint' {
        $ids = @($rows.'ANSSI ID')
        foreach ($id in $ids) { $id | Should -Match '^(vuln|warning)_[a-z0-9_]+$' }
        @($ids | Sort-Object -Unique).Count | Should -Be $ids.Count
        # 75 numbered checkpoints, and vuln_sd_failed_sd_read_on_priv without a number.
        @($ids -like 'vuln_*').Count | Should -Be 76
    }

    It 'lists every checkpoint number from 001 to 075 once' {
        $checkpoints = @($rows | Where-Object 'ANSSI ID' -Like 'vuln_*')
        $numbers = @($checkpoints.Number | Where-Object { $_ -ne '-' })
        $expected = @(1..75 | ForEach-Object { '{0:D3}' -f $_ })
        @($numbers | Sort-Object) | Should -Be $expected
    }

    It 'gives every ANSSI warning a number of its own after the checkpoints' {
        $numbers = @($rows | Where-Object 'ANSSI ID' -Like 'warning_*' | ForEach-Object Number)
        foreach ($number in $numbers) {
            $number | Should -Match '^\d{3}$'
            [int]$number | Should -BeGreaterThan 75
        }
        @($numbers | Sort-Object -Unique).Count | Should -Be $numbers.Count
    }

    It 'gives every row a coverage of Full, Partial or None' {
        foreach ($row in $rows) {
            $row.Coverage | Should -BeIn @('Full', 'Partial', 'None') -Because $row.'ANSSI ID'
        }
    }

    It 'explains every row that is not Full' {
        foreach ($row in @($rows | Where-Object Coverage -NE 'Full')) {
            $because = "$($row.'ANSSI ID') is $($row.Coverage)"
            $row.Notes | Should -Not -BeNullOrEmpty -Because $because
        }
    }

    It 'marks a row without a pack test as None' {
        foreach ($row in @($rows | Where-Object 'Pack test' -EQ '')) {
            $row.Coverage | Should -Be 'None' -Because "$($row.'ANSSI ID') has no pack test"
        }
    }

    It 'names only pack tests that exist, under their own number' {
        foreach ($row in @($rows | Where-Object 'Pack test' -NE '')) {
            $row.'Pack test' | Should -BeIn $knownTests
            $row.'Pack test' | Should -Be "MP.ANSSI.$($row.Number)"
        }
    }

    It 'lists <Id> once, as Full or Partial, with its title' -ForEach $packTests {
        $listed = @($rows | Where-Object 'Pack test' -EQ $Id)
        $listed.Count | Should -Be 1
        $listed[0].Coverage | Should -BeIn @('Full', 'Partial')
        $listed[0].'Pack test title' | Should -Be $Title
    }

    It 'points <Id> .LINK to its pack documentation page' -ForEach $packTests {
        $expectedUrl = $helpUrlTemplate -replace '\{Id\}', $Id
        $Link | Should -Be $expectedUrl
    }
}
