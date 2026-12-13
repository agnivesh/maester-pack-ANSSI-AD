BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-SidByte {
        param([long[]] $SubAuthority)
        $data = [System.Collections.Generic.List[byte]]::new()
        $data.Add(1)
        $data.Add([byte]$SubAuthority.Count)
        $data.AddRange([byte[]](0, 0, 0, 0, 0, 5))
        foreach ($value in $SubAuthority) {
            $data.AddRange([BitConverter]::GetBytes([uint32]$value))
        }
        , $data.ToArray()
    }

    function Get-DescriptorByte {
        param(
            [int] $OwnerOffset = 20,
            [byte[]] $Sid = (ConvertTo-SidByte -SubAuthority 21, 1, 2, 3, 512)
        )
        $data = [System.Collections.Generic.List[byte]]::new()
        $data.AddRange([byte[]](1, 0, 4, 128))
        $data.AddRange([BitConverter]::GetBytes([int32]$OwnerOffset))
        $data.AddRange([byte[]](0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        $data.AddRange($Sid)
        , $data.ToArray()
    }

    function Get-Owner {
        param([AllowNull()] [object] $Descriptor)
        InModuleScope Maester -Parameters @{ Descriptor = $Descriptor } {
            param($Descriptor)
            Get-MtAnssiAdSecurityDescriptorOwnerSid -Descriptor $Descriptor
        }
    }
}

Describe 'Get-MtAnssiAdSecurityDescriptorOwnerSid' {
    It 'reads the owner SID at the offset given in the descriptor header' {
        Get-Owner -Descriptor (Get-DescriptorByte) | Should -BeExactly 'S-1-5-21-1-2-3-512'
    }

    It 'reads a builtin owner SID' {
        $bytes = Get-DescriptorByte -Sid (ConvertTo-SidByte -SubAuthority 32, 544)

        Get-Owner -Descriptor $bytes | Should -BeExactly 'S-1-5-32-544'
    }

    It 'returns $null for a descriptor without an owner' {
        $null -eq (Get-Owner -Descriptor (Get-DescriptorByte -OwnerOffset 0)) | Should -Be $true
    }

    It 'throws for bytes too short to be a descriptor' -ForEach @(
        @{ Length = 0 }
        @{ Length = 5 }
        @{ Length = 19 }
    ) {
        $bytes = [byte[]]@((Get-DescriptorByte) | Select-Object -First $Length)

        { Get-Owner -Descriptor $bytes } | Should -Throw '*fewer than its header*'
    }

    It 'returns $null without a descriptor' {
        $null -eq (Get-Owner -Descriptor $null) | Should -Be $true
    }

    It 'throws when the header <Name>' -ForEach @(
        @{ Name = 'has another revision'; Index = 0; Value = 2; Like = '*revision 2*' }
        @{ Name = 'is not self-relative'; Index = 3; Value = 0; Like = '*not self-relative*' }
        @{ Name = 'puts the owner inside itself'; Index = 4; Value = 2; Like = '*position 2*' }
    ) {
        $bytes = Get-DescriptorByte
        $bytes[$Index] = $Value

        { Get-Owner -Descriptor $bytes } | Should -Throw $Like
    }

    It 'throws for an owner offset inside the header, even when a SID can be read there' {
        # The header bytes from 8 on read as S-1-5-18 (SYSTEM), an expected owner.
        $bytes = Get-DescriptorByte -OwnerOffset 8
        (ConvertTo-SidByte -SubAuthority 18).CopyTo($bytes, 8)

        { Get-Owner -Descriptor $bytes } | Should -Throw '*position 8*header*'
    }

    It 'reads an owner right after the header' {
        Get-Owner -Descriptor (Get-DescriptorByte -OwnerOffset 20) |
            Should -BeExactly 'S-1-5-21-1-2-3-512'
    }

    It 'throws for an owner offset outside the bytes' {
        { Get-Owner -Descriptor (Get-DescriptorByte -OwnerOffset 200) } | Should -Throw
    }
}
