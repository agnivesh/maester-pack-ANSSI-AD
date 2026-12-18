BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # KeyID (32 bytes) and KeyMaterial (4 bytes), which every key must hold.
    $script:required = [byte[]](@(32, 0, 1) + @(1) * 32 + @(4, 0, 3, 7, 7, 7, 7))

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
        # Version 0x200, entry 0x0A of length 0, then the entries a key must have.
        $bytes = [byte[]](@(0, 2, 0, 0, 0, 0, 0x0A) + $required + @(1, 0, 4, 1))

        $read = Read-Entry $bytes

        $read.Valid | Should -BeTrue
        $read.Field[10].Length | Should -Be 0
        $read.Field[4] | Should -Be 1
    }

    It 'is not valid when an identifier repeats, so that no entry replaces another' {
        $read = Read-Entry ([byte[]]([byte[]]@(0, 2, 0, 0) + $required + @(1, 0, 4, 1, 1, 0, 4, 7)))

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Match 'repeats'
    }

    It 'is not valid when <Name> has the wrong length' -ForEach @(
        @{ Name = 'KeyID'; Entry = [byte[]](@(3, 0, 1) + @(1) * 3) }
        @{ Name = 'KeyHash'; Entry = [byte[]](@(5, 0, 2) + @(1) * 5) }
    ) {
        $read = Read-Entry ([byte[]]([byte[]]@(0, 2, 0, 0) + $Entry + @(1, 0, 4, 1)))

        $read.Valid | Should -BeFalse
        $read.Reason | Should -Match 'length'
    }

    It 'accepts KeyID and KeyHash of 32 bytes' {
        $hash = [byte[]](@(32, 0, 2) + @(2) * 32)
        $read = Read-Entry ([byte[]]([byte[]]@(0, 2, 0, 0) + $hash + $required + @(1, 0, 4, 1)))

        $read.Valid | Should -BeTrue
    }

    It 'is not valid when an entry runs past the end' {
        $read = Read-Entry ([byte[]]@(0, 2, 0, 0, 5, 0, 4, 1))

        $read.Valid | Should -BeFalse
    }
}
