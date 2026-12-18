function Merge-MtAnssiAdInheritedRight {
    <#
    .SYNOPSIS
    Shows an entry that many objects inherit once, where it is set.

    .DESCRIPTION
    A right set on the domain root or on an organizational unit appears again on every object
    below that inherits it. This keeps the rows of entries that are set on the object itself and
    counts, for each, the distinct objects with inherited rows of the same trustee and right below it (the closest place
    where the entry is set takes the count): DisplayName then says "inherited by N objects below".
    Two entries of the same trustee and right on one object give one row. An inherited row whose
    place of origin is not among the rows is kept as it is.

    .PARAMETER Row
    The rows of Get-MtAnssiAdUntrustedRight, with DistinguishedName, Sid, Control and IsInherited.

    .EXAMPLE
    Merge-MtAnssiAdInheritedRight -Row $findings

    Returns one row for a right set on the domain root and inherited by 300 units.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Row
    )

    $set = @{}
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Row | Where-Object { -not $_.IsInherited }) {
        $key = "$($item.Sid)|$($item.Control)|$($item.DistinguishedName)".ToLowerInvariant()
        if ($set.ContainsKey($key)) { continue }
        $set[$key] = $item
        $kept.Add($item)
    }
    $count = @{}
    foreach ($item in $Row) {
        if (-not $item.IsInherited) { continue }
        $origin = Get-MtAnssiAdInheritedOrigin -Row $item -Set $set
        if (-not $origin) { $kept.Add($item); continue }
        if (-not $count.ContainsKey($origin)) {
            $count[$origin] = [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        $null = $count[$origin].Add([string]$item.DistinguishedName)
    }
    foreach ($key in $count.Keys) {
        $number = $count[$key].Count
        $noun = if ($number -eq 1) { 'object' } else { 'objects' }
        $set[$key].DisplayName = "inherited by $number $noun below"
    }
    return $kept.ToArray()
}
