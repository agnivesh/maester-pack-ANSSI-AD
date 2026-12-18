function Get-MtAnssiAdSddlRight {
    <#
    .SYNOPSIS
    Turns the rights field of an ACE in SDDL into the number that it stands for, as text.

    .DESCRIPTION
    The field is a list of two-letter codes (CC DC LC SW RP WP DT LO CR SD RC WD WO GA GR GW GX)
    or a number written 0x followed by hexadecimal digits. The result is the decimal number, so
    that the order of the codes does not matter. An empty field is 0. Throws for another code,
    an odd number of letters and a number that is not hexadecimal.

    .PARAMETER Right
    The rights field.

    .EXAMPLE
    Get-MtAnssiAdSddlRight -Right 'RPWP'

    Returns '48'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Right
    )

    if ($Right -match '^0x[0-9a-f]+$') {
        $number = [uint64]0
        $style = [System.Globalization.NumberStyles]::AllowHexSpecifier
        $isNumber = [uint64]::TryParse($Right.Substring(2), $style, $null, [ref]$number)
        if ($isNumber -and $number -le [uint32]::MaxValue) { return [string]$number }
        throw "The ACE rights '$Right' are not known."
    }
    $bit = @{
        CC = 0x1; DC = 0x2; LC = 0x4; SW = 0x8; RP = 0x10; WP = 0x20; DT = 0x40; LO = 0x80
        CR = 0x100; SD = 0x10000; RC = 0x20000; WD = 0x40000; WO = 0x80000; GA = 0x10000000
        GX = 0x20000000; GW = 0x40000000; GR = [uint32]2147483648
    }
    $mask = [uint64]0
    $code = @([regex]::Matches($Right.ToUpperInvariant(), '..') | ForEach-Object Value)
    if ($Right.Length % 2 -or @($code | Where-Object { -not $bit.ContainsKey($_) })) {
        throw "The ACE rights '$Right' are not known."
    }
    foreach ($name in $code) { $mask = $mask -bor [uint64]$bit[$name] }
    return [string]$mask
}
