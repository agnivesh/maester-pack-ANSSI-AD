function Get-MtAnssiAdDnReferenceValue {
    <#
    .SYNOPSIS
    Reads the names that one entry of an extended search refers to, long lists to their end.

    .DESCRIPTION
    Returns one object per value, with DistinguishedName (the plain name) and Sid
    (ConvertFrom-MtAnssiAdExtendedDn). When the directory returned a first range, such as
    member;range=0-1499, the next ones are read with the same control, from the plain name of the
    entry. Throws when a range does not come back or does not start where it must, or when there
    are values in ranges but not in exactly one, so a caller never works on part of the list.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER Entry
    The entry, as the directory returned it.

    .PARAMETER DistinguishedName
    The plain name of the entry.

    .PARAMETER Attribute
    The attribute, without a range.

    .EXAMPLE
    Get-MtAnssiAdDnReferenceValue -Connection $connection -Entry $entry -DistinguishedName $dn `
        -Attribute member

    Returns the members of the group with their SIDs.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Connection,
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string] $DistinguishedName,
        [Parameter(Mandatory)] [string] $Attribute
    )

    $name = Select-MtAnssiAdLdapRange -Entry $Entry -Name $Attribute
    if (-not $name -and -not (Test-MtAnssiAdPopulatedRange -Entry $Entry -Name $Attribute)) {
        $name = @($Entry.Attributes.AttributeNames | Where-Object { $_ -eq $Attribute })[0]
        if (-not $name) { return }
    }
    $start = 0
    while ($true) {
        $next = Get-MtAnssiAdNextRangeStart -Name $name -Start $start
        if ($null -eq $next) {
            throw "The directory did not return the values of $Attribute from $start on " +
            "$DistinguishedName."
        }
        foreach ($value in $Entry.Attributes[$name].GetValues([string])) {
            ConvertFrom-MtAnssiAdExtendedDn -Value $value
        }
        if ($next -eq 0) { return }
        $start = $next
        $response = Send-MtAnssiAdExtendedDnRequest -Connection $Connection -Scope Base `
            -SearchBase $DistinguishedName -Filter '(objectClass=*)' `
            -Attribute "$Attribute;range=$start-*"
        $Entry = @($response.Entries)[0]
        $name = Select-MtAnssiAdLdapRange -Entry $Entry -Name $Attribute
    }
}
