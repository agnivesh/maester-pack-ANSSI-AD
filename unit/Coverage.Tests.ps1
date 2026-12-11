BeforeDiscovery {
    $root = Split-Path -Path $PSScriptRoot
    $script:packTests = @(
        Get-ChildItem -Path (Join-Path $root 'pack/tests') -Filter 'Test.MP.ANSSI.*.ps1' |
            ForEach-Object {
                $title = (Select-String -Path $_.FullName -Pattern "Title = '([^']+)'").Matches |
                    Select-Object -First 1
                @{ Id = $_.BaseName -replace '^Test\.', ''; Title = $title.Groups[1].Value }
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
}

Describe 'COVERAGE.csv' {
    It 'has the expected columns' {
        $rows[0].PSObject.Properties.Name | Should -Be @(
            'Number', 'ANSSI ID', 'ANSSI title', 'ANSSI level', 'Pack test', 'Pack test title',
            'Coverage', 'Notes')
    }

    It 'has one row per ANSSI checkpoint' {
        $ids = @($rows.'ANSSI ID')
        foreach ($id in $ids) { $id | Should -Match '^vuln_[a-z0-9_]+$' }
        @($ids | Sort-Object -Unique).Count | Should -Be $ids.Count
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
}
