function ConvertTo-MtAnssiAdTrustAttributeText {
    <#
    .SYNOPSIS
    Describes a trustAttributes value in words.

    .DESCRIPTION
    Lists the Active Directory trust attribute flags whose bit is set, followed by the value in
    hexadecimal, for example 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)'. The bits are those
    of MS-ADTS 6.1.6.7.9. Bits it does not know are named 'other bits'. Zero gives 'None (0x0)';
    an empty value gives 'Not set'; text that is not a number is given back as such.

    .PARAMETER Value
    The value of trustAttributes, as a number or as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdTrustAttributeText -Value 0x48

    Returns 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $text = ([string]$Value).Trim()
    if ([string]::IsNullOrEmpty($text)) { return 'Not set' }
    $number = 0
    $style = [System.Globalization.NumberStyles]::Integer
    $parseText = $text
    if ($text -match '^0x([0-9a-fA-F]+)$') {
        $style = [System.Globalization.NumberStyles]::AllowHexSpecifier
        $parseText = $Matches[1]
    }
    if (-not [int]::TryParse($parseText, $style,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) {
        return "Not a number: $text"
    }
    if ($number -eq 0) { return 'None (0x0)' }

    $flags = @(
        @{ Bit = 0x1; Name = 'NON_TRANSITIVE' }
        @{ Bit = 0x2; Name = 'UPLEVEL_ONLY' }
        @{ Bit = 0x4; Name = 'QUARANTINED_DOMAIN' }
        @{ Bit = 0x8; Name = 'FOREST_TRANSITIVE' }
        @{ Bit = 0x10; Name = 'CROSS_ORGANIZATION' }
        @{ Bit = 0x20; Name = 'WITHIN_FOREST' }
        @{ Bit = 0x40; Name = 'TREAT_AS_EXTERNAL' }
        @{ Bit = 0x80; Name = 'USES_RC4_ENCRYPTION' }
        @{ Bit = 0x200; Name = 'CROSS_ORGANIZATION_NO_TGT_DELEGATION' }
        @{ Bit = 0x400; Name = 'PIM_TRUST' }
        @{ Bit = 0x800; Name = 'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION' }
        @{ Bit = 0x1000; Name = 'DISABLE_AUTH_TARGET_VALIDATION' }
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($flag in $flags) {
        if (($number -band $flag.Bit) -ne 0) { $parts.Add($flag.Name) }
    }
    if (($number -band (-bnot 0x1EFF)) -ne 0) { $parts.Add('other bits') }

    return '{0} (0x{1:X})' -f ($parts -join ', '), $number
}
