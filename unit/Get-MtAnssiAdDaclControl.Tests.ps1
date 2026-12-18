BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    function Get-Control {
        param([uint16] $Control)
        $bytes = ConvertTo-BinaryDescriptor -Ace @()
        [BitConverter]::GetBytes($Control).CopyTo($bytes, 2)
        InModuleScope Maester -Parameters @{ Bytes = $bytes } {
            param($Bytes)
            Get-MtAnssiAdDaclControl -Descriptor $Bytes
        }
    }
}

Describe 'Get-MtAnssiAdDaclControl' {
    It 'returns the control flags of a descriptor with a DACL' -ForEach @(
        @{ Control = 0x8004 }, @{ Control = 0x9004 }, @{ Control = 0x9C07 }
    ) {
        Get-Control -Control $Control | Should -Be $Control
    }

    It 'throws when the DACL-present flag is clear, whatever the other flags say' {
        { Get-Control -Control 0x9000 } | Should -Throw '*holds no DACL*'
    }

    It 'throws when the descriptor is not self-relative' {
        { Get-Control -Control 0x1004 } | Should -Throw '*not self-relative*'
    }

    It 'throws when the descriptor is shorter than its header' {
        {
            InModuleScope Maester { Get-MtAnssiAdDaclControl -Descriptor ([byte[]](1, 0, 4)) }
        } | Should -Throw '*fewer than its header*'
    }
}
