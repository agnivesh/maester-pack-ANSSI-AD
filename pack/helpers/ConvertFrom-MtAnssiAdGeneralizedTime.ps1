function ConvertFrom-MtAnssiAdGeneralizedTime {
    <#
    .SYNOPSIS
    Converts a generalized time of the directory, such as 20261218123456.0Z, to a UTC date.

    .DESCRIPTION
    whenCreated, whenChanged and currentTime hold fourteen digits (year to second), an optional
    fraction and Z. Returns the date with Kind Utc, or nothing when the text is missing or is
    not such a time, so the caller never works with a guess.

    .PARAMETER Text
    The value as text.

    .EXAMPLE
    ConvertFrom-MtAnssiAdGeneralizedTime -Text '20261218123456.0Z'

    Returns 2026-12-18 12:34:56 UTC.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string] $Text
    )

    if ($Text -notmatch '^(\d{14})(\.\d+)?Z$') { return }
    $time = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
        [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $isTime = [datetime]::TryParseExact($Matches[1], 'yyyyMMddHHmmss',
        [cultureinfo]::InvariantCulture, $styles, [ref]$time)
    if ($isTime) { return $time }
}
