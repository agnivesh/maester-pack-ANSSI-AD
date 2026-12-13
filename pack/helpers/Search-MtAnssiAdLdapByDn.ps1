function Search-MtAnssiAdLdapByDn {
    <#
    .SYNOPSIS
    Reads attributes of a list of objects, given by distinguished name, with the pack's search.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap with a filter that matches the objects by distinguished name,
    (|(distinguishedName=...)(...)), the values escaped for the filter, in batches so that a
    filter stays short. Returns the rows of every batch; an object that the identity cannot read
    or that does not exist has no row. Throws when a search throws, so a caller never works on
    part of the objects.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes.

    .PARAMETER FilterAttribute
    The attribute to compare with the names: distinguishedName by default. With memberOf, the
    search returns the direct members of the groups named.

    .PARAMETER BatchSize
    The number of objects per search, 100 by default.

    .EXAMPLE
    Search-MtAnssiAdLdapByDn -Evidence $adState.ProtocolEvidence -DistinguishedName $dns `
        -Attribute 'msDS-ResultantPSO'

    Returns one row per object read.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),

        [ValidateSet('distinguishedName', 'memberOf')]
        [string] $FilterAttribute = 'distinguishedName',

        [ValidateRange(1, 500)]
        [int] $BatchSize = 100
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    for ($start = 0; $start -lt $DistinguishedName.Count; $start += $BatchSize) {
        $end = [Math]::Min($start + $BatchSize, $DistinguishedName.Count) - 1
        $terms = foreach ($dn in $DistinguishedName[$start..$end]) {
            "($FilterAttribute=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $dn))"
        }
        $found = Search-MtAnssiAdLdap -Evidence $Evidence -Filter "(|$($terms -join ''))" `
            -Attribute $Attribute -BinaryAttribute $BinaryAttribute
        foreach ($row in $found) { $rows.Add($row) }
    }
    return $rows.ToArray()
}
