function Get-MtAnssiAdInheritedOrigin {
    <#
    .SYNOPSIS
    Finds the closest object above a row where the same entry is set.

    .DESCRIPTION
    Walks up the distinguished name of an inherited row, one name at a time (a comma escaped with
    a backslash is part of a name), and returns the first key of Set that has the same trustee and
    right, or $null. It stops when a name cannot be shortened (only an escaped comma is left).

    .PARAMETER Row
    An inherited row, with DistinguishedName, Sid and Control.

    .PARAMETER Set
    A hashtable whose keys are "sid|control|distinguished name" in lower case.

    .EXAMPLE
    Get-MtAnssiAdInheritedOrigin -Row $row -Set $set

    Returns the key of the entry that the row inherits, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [hashtable] $Set
    )

    $parent = [string]$Row.DistinguishedName
    while ($parent -match ',') {
        $next = $parent -replace '^(?:[^,\\]|\\.)+,', ''
        if ($next -eq $parent) { return $null }
        $parent = $next
        $key = "$($Row.Sid)|$($Row.Control)|$parent".ToLowerInvariant()
        if ($Set.ContainsKey($key)) { return $key }
    }
    return $null
}
