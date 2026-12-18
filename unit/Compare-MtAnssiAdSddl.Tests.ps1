BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Compare-Sddl {
        param([string] $Actual, [string] $Expected)
        InModuleScope Maester -Parameters @{ A = $Actual; E = $Expected } {
            param($A, $E)
            Compare-MtAnssiAdSddl -Actual $A -Expected $E
        }
    }
}

Describe 'Compare-MtAnssiAdSddl' {
    BeforeAll {
        $script:base = 'D:(A;;RPWP;;;DA)(A;;GA;;;SY)' +
        '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)'
    }

    It 'finds no difference for the same descriptor' {
        $result = Compare-Sddl $base $base

        $result.IsSame | Should -BeTrue
        @($result.Added).Count | Should -Be 0
        @($result.Removed).Count | Should -Be 0
    }

    It 'finds no difference when the order, the rights order, an alias or the case differ' {
        $other = 'D:(OA;;CR;AB721A53-1E2F-11D0-9819-00AA0040529B;;S-1-1-0)' +
        '(A;;GA;;;sy)(A;;WPRP;;;DA)'

        (Compare-Sddl $other $base).IsSame | Should -BeTrue
    }

    It 'reports an entry that was added, as written' {
        $result = Compare-Sddl "$base(A;;GA;;;WD)" $base

        $result.IsSame | Should -BeFalse
        $result.Added | Should -Be @('(A;;GA;;;WD)')
        @($result.Removed).Count | Should -Be 0
    }

    It 'reports an entry that is missing, as written in the expected descriptor' {
        $result = Compare-Sddl 'D:(A;;RPWP;;;DA)(A;;GA;;;SY)' $base

        $result.Removed | Should -Be @('(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)')
        @($result.Added).Count | Should -Be 0
    }

    It 'reports a changed entry as one removed and one added' {
        $result = Compare-Sddl 'D:(A;;RPWP;;;DA)(A;;GA;;;SY)(A;;CR;;;WD)' $base

        @($result.Added).Count | Should -Be 1
        @($result.Removed).Count | Should -Be 1
    }

    It 'counts an entry that is repeated' {
        $result = Compare-Sddl "$base(A;;GA;;;SY)" $base

        $result.Added | Should -Be @('(A;;GA;;;SY)')
    }

    It 'reports a change of the protection flag' {
        $result = Compare-Sddl "D:P$($base.Substring(2))" $base

        $result.IsSame | Should -BeFalse
        $result.FlagChanged | Should -BeTrue
        @($result.Added).Count | Should -Be 0
    }

    It 'does not look at the SACL' {
        (Compare-Sddl "${base}S:(AU;SA;RP;;;WD)" $base).IsSame | Should -BeTrue
    }

    It 'throws when a descriptor cannot be read' {
        { Compare-Sddl 'D:(A;;ZZ;;;DA)' $base } | Should -Throw
        { Compare-Sddl $base 'D:(A;;ZZ;;;DA)' } | Should -Throw
    }
}
