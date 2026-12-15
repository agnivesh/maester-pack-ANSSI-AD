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

    function Get-Setting {
        param([AllowNull()] [object[]] $Property)
        InModuleScope Maester -Parameters @{ Property = $Property } {
            param($Property)
            Get-MtAnssiAdDnsZoneSetting -Property $Property
        }
    }

    function Get-AllowUpdate {
        param([AllowNull()] [object[]] $Property)
        (Get-Setting -Property $Property).AllowUpdate
    }

    $script:type = ConvertTo-PropertyValue -Id 1 -Data ([byte[]](1, 0, 0, 0))
}

Describe 'Get-MtAnssiAdDnsZoneSetting' {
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
        @{ Name = 'the only value is shorter than the header'; Kind = 'short' }
    ) {
        # Assigned in each branch: the output of a switch would unroll the byte arrays.
        $property = $null
        switch ($Kind) {
            'other' { $property = @(, $script:type) }
            'short' {
                $short = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)
                $property = @(, $short)
            }
        }

        $null -eq (Get-AllowUpdate -Property $property) | Should -Be $true
    }

    It 'takes the documented default 0 (ZONE_UPDATE_OFF) when allow-update <Name>' -ForEach @(
        @{ Name = 'holds no data'; Length = 0; Data = ([byte[]]@()) }
        @{ Name = 'says DataLength is 0, whatever follows'; Length = 0; Data = ([byte[]]@(1)) }
    ) {
        $property = @($script:type, (ConvertTo-PropertyValue -Id 2 -Data $Data -Length $Length))

        Get-AllowUpdate -Property $property | Should -Be 0
    }

    It 'skips a short value and reads the next allow-update property' {
        $short = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)
        $property = @($short, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@(1))))

        Get-AllowUpdate -Property $property | Should -Be 1
    }

    It 'reads the zone type <Value>' -ForEach @(
        @{ Value = 1 }
        @{ Value = 2 }
        @{ Value = 3 }
        @{ Value = 4 }
    ) {
        $property = @(, (ConvertTo-PropertyValue -Id 1 -Data ([byte[]]($Value, 0, 0, 0))))

        (Get-Setting -Property $property).Type | Should -Be $Value
    }

    It 'takes the documented default, a primary zone, when the zone type holds no data' {
        $property = @(, (ConvertTo-PropertyValue -Id 1 -Data ([byte[]]@(3)) -Length 0))

        (Get-Setting -Property $property).Type | Should -Be 1
    }

    It 'returns no zone type when the property is missing' {
        $property = @(, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@(2))))

        $setting = Get-Setting -Property $property

        $null -eq $setting.Type | Should -Be $true
        $setting.AllowUpdate | Should -Be 2
    }

    It 'reads the zone type and the update setting from the same values' {
        $property = @($script:type, (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@(1))))

        $setting = Get-Setting -Property $property

        $setting.Type | Should -Be 1
        $setting.AllowUpdate | Should -Be 1
    }

    It 'reads a value of exactly 21 bytes' {
        $header = [byte[]](1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0)

        Get-AllowUpdate -Property @(, [byte[]]($header + [byte]1)) | Should -Be 1
    }
}
