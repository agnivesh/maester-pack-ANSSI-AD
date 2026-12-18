BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Read-Entry {
        param([byte[]] $Bytes)
        InModuleScope Maester -Parameters @{ Bytes = $Bytes } {
            param($Bytes)
            Read-MtAnssiAdKeyCredentialEntry -Bytes $Bytes
        }
    }
}

Describe 'Read-MtAnssiAdKeyCredentialEntry' {
    It 'keeps an entry with no value empty, and reads the entry after it' {
        # Version 0x200, entry 0x0A of length 0, then entry 0x04 (usage) of length 1.
        $bytes = [byte[]]@(0, 2, 0, 0, 0, 0, 0x0A, 1, 0, 4, 1)

        $read = Read-Entry $bytes

        $read.Valid | Should -BeTrue
        $read.Field[10].Length | Should -Be 0
        $read.Field[4] | Should -Be 1
    }

    It 'is not valid when an identifier repeats, so that no entry replaces another' {
        $read = Read-Entry ([byte[]]@(0, 2, 0, 0, 1, 0, 4, 1, 1, 0, 4, 7))

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Match 'repeats'
    }

    It 'is not valid when an entry runs past the end' {
        $read = Read-Entry ([byte[]]@(0, 2, 0, 0, 5, 0, 4, 1))

        $read.Valid | Should -BeFalse
    }
}
