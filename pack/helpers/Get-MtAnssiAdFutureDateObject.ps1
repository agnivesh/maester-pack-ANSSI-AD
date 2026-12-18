function Get-MtAnssiAdFutureDateObject {
    <#
    .SYNOPSIS
    Keeps the objects whose creation or change date is later than a limit.

    .DESCRIPTION
    The domain controller has already filtered by date; this checks each row again with the
    dates it returned (whenCreated and whenChanged, generalized times in UTC), so that a row is
    reported only when a date it holds is really after the limit. Returns Object (Name,
    DistinguishedName, Created, Changed, and Which, the attribute or attributes after the limit)
    and Unparsed, the number of rows with a date that is missing or does not read as a time. Such
    a row is still judged by the other date.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with whenCreated and whenChanged.

    .PARAMETER Limit
    The date in UTC that a date must be after to be reported.

    .EXAMPLE
    Get-MtAnssiAdFutureDateObject -Row $rows -Limit $limit

    Returns Object and Unparsed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [datetime] $Limit
    )

    $found = [System.Collections.Generic.List[object]]::new()
    $unparsed = 0
    foreach ($item in $Row) {
        $date = @{}
        foreach ($name in 'whenCreated', 'whenChanged') {
            $text = [string]@($item.Attribute[$name])[0]
            $parsed = [datetime]::MinValue
            $isTime = $text -match '^\d{14}(\.\d+)?Z$' -and [datetime]::TryParseExact(
                $text.Substring(0, 14), 'yyyyMMddHHmmss', [cultureinfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
                [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$parsed)
            if ($isTime) { $date[$name] = $parsed }
        }
        if ($date.Count -lt 2) { $unparsed++ }
        $which = @('whenCreated', 'whenChanged' | Where-Object {
                $date.ContainsKey($_) -and $date[$_] -gt $Limit })
        if ($which.Count -eq 0) { continue }
        $dn = [string]$item.DistinguishedName
        $found.Add([PSCustomObject]@{
                Name              = ($dn -replace '^[A-Za-z]+=((?:[^,\\]|\\.)*),.*$', '$1')
                DistinguishedName = $dn
                Created           = $date['whenCreated']
                Changed           = $date['whenChanged']
                Which             = $which -join ', '
            })
    }
    return [pscustomobject]@{ Object = $found.ToArray(); Unparsed = $unparsed }
}
