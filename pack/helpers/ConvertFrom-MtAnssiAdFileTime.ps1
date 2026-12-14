function ConvertFrom-MtAnssiAdFileTime {
    <#
    .SYNOPSIS
    Converts the value of a date attribute that LDAP returns as a FILETIME.

    .DESCRIPTION
    Attributes such as pwdLastSet and lastLogonTimestamp hold the number of 100 nanosecond
    intervals since 1601-01-01 UTC. Returns Read, $true when the attribute held one value that is
    a valid date or 0, and Date, the UTC date, or $null for 0 (the date was never set) and for a
    value that was not read: an absent value, one that is not a number, negative, beyond the last
    date that .NET can show, or one of several.

    .PARAMETER Value
    The values that the directory returned for the attribute, as text.

    .EXAMPLE
    ConvertFrom-MtAnssiAdFileTime -Value '0'

    Returns Read $true and Date $null: the password was never set.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Value
    )

    $unread = [pscustomobject]@{ Read = $false; Date = $null }
    if ($null -eq $Value -or @($Value).Count -ne 1) { return $unread }
    $ticks = [long]0
    $isNumber = [long]::TryParse([string]$Value[0], [System.Globalization.NumberStyles]::Integer,
        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$ticks)
    if (-not $isNumber -or $ticks -lt 0) { return $unread }
    if ($ticks -eq 0) { return [pscustomobject]@{ Read = $true; Date = $null } }
    # [datetime]::MaxValue in FILETIME ticks; anything above cannot be shown.
    if ($ticks -gt 2650467743999999999) { return $unread }
    return [pscustomobject]@{ Read = $true; Date = [datetime]::FromFileTimeUtc($ticks) }
}
