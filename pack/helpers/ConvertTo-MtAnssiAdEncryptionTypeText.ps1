function ConvertTo-MtAnssiAdEncryptionTypeText {
    <#
    .SYNOPSIS
    Describes a msDS-SupportedEncryptionTypes value in words.

    .DESCRIPTION
    Lists the Kerberos encryption types and features whose bit is set, followed by the value in
    hexadecimal, for example 'RC4, AES128, AES256 (0x1C)'. The bits are those of MS-KILE 2.2.7:
    the encryption types, and the feature flags FAST, compound identity, claims and resource SID
    compression, which are not encryption types. Bits it does not know are named 'other bits'.
    An empty value or 0 gives 'Not set'; text that is not a number is given back as such.

    .PARAMETER Value
    The value of msDS-SupportedEncryptionTypes, as a number or as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdEncryptionTypeText -Value 28

    Returns 'RC4, AES128, AES256 (0x1C)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $text = [string]$Value
    $number = 0
    if ([string]::IsNullOrEmpty($text)) { return 'Not set' }
    if (-not [int]::TryParse($text, [ref]$number)) { return "Not a number: $text" }
    if ($number -eq 0) { return 'Not set' }

    $types = @(
        @{ Bit = 1; Name = 'DES-CBC-CRC' }
        @{ Bit = 2; Name = 'DES-CBC-MD5' }
        @{ Bit = 4; Name = 'RC4' }
        @{ Bit = 8; Name = 'AES128' }
        @{ Bit = 16; Name = 'AES256' }
        @{ Bit = 32; Name = 'AES session keys' }
        @{ Bit = 0x40; Name = 'AES128-SHA256' }
        @{ Bit = 0x80; Name = 'AES256-SHA384' }
        @{ Bit = 0x10000; Name = 'FAST supported' }
        @{ Bit = 0x20000; Name = 'compound identity supported' }
        @{ Bit = 0x40000; Name = 'claims supported' }
        @{ Bit = 0x80000; Name = 'resource SID compression disabled' }
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($type in $types) {
        if (($number -band $type.Bit) -ne 0) { $parts.Add($type.Name) }
    }
    if (($number -band (-bnot 0xF00FF)) -ne 0) { $parts.Add('other bits') }

    return '{0} (0x{1:X})' -f ($parts -join ', '), $number
}
