BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertFrom-SidByte {
        param([AllowNull()] [byte[]] $Byte)
        InModuleScope Maester -Parameters @{ Byte = $Byte } {
            param($Byte)
            ConvertFrom-MtAnssiAdSidByte -Byte $Byte
        }
    }
}

Describe 'ConvertFrom-MtAnssiAdSidByte' {
    It 'reads <Sid>' -ForEach @(
        @{
            Sid  = 'S-1-5-32-554'
            Byte = @(1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x2A, 2, 0, 0)
        }
        @{ Sid = 'S-1-5-7'; Byte = @(1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0) }
        @{ Sid = 'S-1-1-0'; Byte = @(1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0) }
        @{
            Sid  = 'S-1-5-21-4294967295-1-256-512'
            Byte = @(1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0,
                0, 1, 0, 0, 0, 2, 0, 0)
        }
        @{ Sid = 'S-1-0'; Byte = @(1, 0, 0, 0, 0, 0, 0, 0) }
        @{ Sid = 'S-1-1099511627775-1'; Byte = @(1, 1, 0, 255, 255, 255, 255, 255, 1, 0, 0, 0) }
        @{ Sid = 'S-1-281474976710655'; Byte = @(1, 0, 255, 255, 255, 255, 255, 255) }
    ) {
        ConvertFrom-SidByte -Byte ([byte[]]$Byte) | Should -BeExactly $Sid
    }

    It 'returns null for <Name>' -ForEach @(
        @{ Name = 'no value'; Byte = $null }
        @{ Name = 'no bytes'; Byte = @() }
        @{ Name = 'a header cut short'; Byte = @(1, 1, 0, 0, 0, 0, 0) }
        @{ Name = 'a missing sub-authority'; Byte = @(1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0) }
        @{ Name = 'bytes after the last sub-authority'
            Byte = @(1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0, 9) }
        @{ Name = 'revision 2'; Byte = @(2, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0) }
        @{
            Name = 'more than 15 sub-authorities'
            Byte = @(1, 16, 0, 0, 0, 0, 0, 5) + @(0) * 64
        }
    ) {
        $value = $null
        if ($null -ne $Byte) { $value = [byte[]]$Byte }

        ConvertFrom-SidByte -Byte $value | Should -BeNullOrEmpty
    }

    It 'reads back what ConvertTo-MtAnssiAdSidFilter wrote, for random SIDs' {
        $random = [System.Random]::new(4242)
        foreach ($round in 1..50) {
            $parts = @(foreach ($index in 0..$random.Next(0, 8)) {
                    [uint32]$random.NextInt64(0, 4294967296)
                })
            $sid = "S-1-$($random.Next(0, 256))-" + ($parts -join '-')
            $hex = InModuleScope Maester -Parameters @{ Sid = $sid } {
                param($Sid)
                ConvertTo-MtAnssiAdSidFilter -Sid $Sid
            }
            $bytes = [byte[]]@(($hex -split '\\' | Where-Object { $_ }) |
                    ForEach-Object { [Convert]::ToByte($_, 16) })

            ConvertFrom-SidByte -Byte $bytes | Should -BeExactly $sid
        }
    }
}
