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
    # Checks from 101 on do not come from ANSSI's checklist: README.md lists them, not COVERAGE.csv.
    $script:anssiTests = @($packTests | Where-Object { [int]($_.Id -replace '^.*\.', '') -le 100 })
    $script:addedTests = @($packTests | Where-Object { [int]($_.Id -replace '^.*\.', '') -gt 100 })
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

    It 'lists <Id> once, as Full or Partial, with its title' -ForEach $anssiTests {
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

Describe 'The checks beyond the ANSSI checklist' {
    BeforeAll {
        $root = Split-Path -Path $PSScriptRoot
        $readme = Get-Content -LiteralPath (Join-Path $root 'README.md') -Raw
        $script:addedRows = @([regex]::Matches(
                $readme, '(?m)^\| `MP\.ANSSI\.(1\d\d)` \| ([^|]+) \| ([^|]+) \| ([^|]+) \|\r?$'))
    }

    It 'README.md lists <Id> once, with its title, the reason and a source' -AllowNullOrEmptyForEach `
        -ForEach $addedTests {
        $number = $Id -replace '^.*\.', ''
        $listed = @($addedRows | Where-Object { $_.Groups[1].Value -eq $number })
        $listed.Count | Should -Be 1
        $listed[0].Groups[2].Value.Trim() | Should -Be $Title
        $listed[0].Groups[3].Value.Trim() | Should -Not -BeNullOrEmpty
        $listed[0].Groups[4].Value | Should -Match '\]\(https://'
    }

    It 'README.md names no such check that does not exist' {
        $known = @($knownTests -replace '^.*\.', '')
        foreach ($row in $addedRows) { $row.Groups[1].Value | Should -BeIn $known }
    }

    It 'COVERAGE.csv holds none of them' {
        @($rows | Where-Object 'Pack test' -Match '\.1\d\d$').Count | Should -Be 0
    }

    It 'the page of <Id> says that it is not from ANSSI' -AllowNullOrEmptyForEach `
        -ForEach $addedTests {
        $page = Join-Path (Split-Path -Path $PSScriptRoot) "pack/tests/Test.$Id.md"
        Get-Content -LiteralPath $page -Raw | Should -Match 'not part of the ANSSI checklist'
    }
}
