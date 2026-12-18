function Get-MtAnssiAdDnsZoneLeftOut {
    <#
    .SYNOPSIS
    Says how many objects below CN=MicrosoftDNS were left out because they are no zone.

    .DESCRIPTION
    Counts the rows of Get-MtAnssiAdDnsZoneFinding whose Kind is not Zone: conflict objects (a
    conflict copy is not served as the zone), RootDNSServers (the root hints) and objects whose
    name starts with two dots (deleted zones and trust anchors). Returns a sentence that names
    each non-empty count, or an empty text when nothing was left out.

    .PARAMETER Zone
    The rows returned by Get-MtAnssiAdDnsZoneFinding.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneLeftOut -Zone $rows

    Returns 'Left out: 2 RootDNSServers object(s). ' when two rows are root hints.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone
    )

    $label = [ordered]@{
        Conflict = 'conflict object(s)'
        RootHint = 'RootDNSServers object(s)'
        Internal = 'object(s) whose name starts with two dots'
    }
    $part = foreach ($kind in $label.Keys) {
        $count = @($Zone | Where-Object { $_.Kind -eq $kind }).Count
        if ($count -gt 0) { "$count $($label[$kind])" }
    }
    if (-not $part) { return '' }
    return "Left out: $($part -join ', '). "
}
