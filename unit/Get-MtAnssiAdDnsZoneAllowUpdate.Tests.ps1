BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # One dnsProperty value as MS-DNSP 2.3.2.1 lays it out.
    function ConvertTo-PropertyValue {
        param([uint32] $Id, [byte[]] $Data, [uint32] $Length = $Data.Length)
        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.AddRange([BitConverter]::GetBytes($Length))
        $bytes.AddRange([BitConverter]::GetBytes([uint32]1))
        $bytes.AddRange([BitConverter]::GetBytes([uint32]0))
        $bytes.AddRange([BitConverter]::GetBytes([uint32]1))
        $bytes.AddRange([BitConverter]::GetBytes($Id))
        $bytes.AddRange($Data)
        $bytes.Add(0)
        , $bytes.ToArray()
    }

    function Get-AllowUpdate {
        param([AllowNull()] [object[]] $Property)
        InModuleScope Maester -Parameters @{ Property = $Property } {
            param($Property)
            Get-MtAnssiAdDnsZoneAllowUpdate -Property $Property
        }
    }

    $script:type = ConvertTo-PropertyValue -Id 1 -Data ([byte[]](1, 0, 0, 0))
}

Describe 'Get-MtAnssiAdDnsZoneAllowUpdate' {
    It 'reads the dynamic update setting <Value>' -ForEach @(
        @{ Value = 0 }
        @{ Value = 1 }
        @{ Value = 2 }
    ) {
        $property = @($script:type, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@($Value))))

        Get-AllowUpdate -Property $property | Should -Be $Value
    }

    It 'returns null when <Name>' -ForEach @(
        @{ Name = 'there is no value'; Kind = 'none' }
        @{ Name = 'no value is the allow-update property'; Kind = 'other' }
        @{ Name = 'the property holds no data'; Kind = 'empty' }
        @{ Name = 'the property says it holds no data, whatever follows'; Kind = 'zeroLength' }
        @{ Name = 'the only value is shorter than the header'; Kind = 'short' }
    ) {
        # Assigned in each branch: the output of a switch would unroll the byte arrays.
        $property = $null
        switch ($Kind) {
            'other' { $property = @(, $script:type) }
            'empty' { $property = @(, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@()))) }
            'zeroLength' {
                $property = @(, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@(1)) -Length 0))
            }
            'short' {
                $short = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)
                $property = @(, $short)
            }
        }

        $null -eq (Get-AllowUpdate -Property $property) | Should -Be $true
    }

    It 'skips a short value and reads the next allow-update property' {
        $short = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)
        $property = @($short, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@(1))))

        Get-AllowUpdate -Property $property | Should -Be 1
    }

    It 'reads a value of exactly 21 bytes' {
        $header = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)

        Get-AllowUpdate -Property @(, [byte[]]($header + [byte]1)) | Should -Be 1
    }
}
