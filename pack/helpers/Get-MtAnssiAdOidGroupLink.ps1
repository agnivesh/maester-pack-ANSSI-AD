function Get-MtAnssiAdOidGroupLink {
    <#
    .SYNOPSIS
    Maps the issuance policy OIDs linked to a group to the groups.

    .DESCRIPTION
    An OID object of class msPKI-Enterprise-Oid below CN=OID names its policy in
    msPKI-Cert-Template-OID, and msDS-OIDToGroupLink names the group whose rights the holder of a
    certificate with that policy gets when logging on (authentication mechanism assurance). The
    directory omits an attribute the identity cannot read (MS-ADTS 3.1.1.4.3), so a hidden link
    looks like no link: the result cannot tell them apart, which the page of the check says.

    Returns Group, a table from the OID to the groups it is linked to (OIDs compared without
    regard to case; when two OID objects have the same OID, as after a replication conflict,
    their groups are merged), Known, the set of the policy OIDs that have an OID object, and
    Unread: one row with Problem for each object that hides its class, has no policy OID (a link
    may be hidden, and cannot be matched to a template) or has a link that is not a distinguished
    name.

    .PARAMETER OidObject
    The objects of the OID container, with msPKI-Cert-Template-OID and msDS-OIDToGroupLink in
    their Attribute table.

    .EXAMPLE
    Get-MtAnssiAdOidGroupLink -OidObject $read.Oid

    Returns Group and Unread.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $OidObject
    )

    $group = @{}
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $unread = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $OidObject) {
        $attribute = $item.Attribute ?? @{}
        $oid = [string]@($attribute['msPKI-Cert-Template-OID'])[0]
        $target = @($attribute['msDS-OIDToGroupLink'] | Where-Object { $_ })
        $problem = ''
        if (@($item.ObjectClass).Count -eq 0) {
            $problem = 'The class of the object was not returned, so a link cannot be excluded.'
        } elseif (-not $oid) {
            $problem = 'Its policy OID (msPKI-Cert-Template-OID) was not returned, so a link ' +
            'cannot be matched to a template or excluded.'
        } elseif (@($target | Where-Object { $_ -notmatch '^(CN|OU|DC)=.' }).Count -gt 0) {
            $problem = 'The link is not a distinguished name that can be read.'
        }
        if ($problem) {
            $unread.Add([PSCustomObject]@{
                    DistinguishedName = $item.DistinguishedName; Name = $item.Name
                    Problem           = $problem })
            continue
        }
        $null = $seen.Add($oid)
        if ($target.Count -eq 0) { continue }
        $merged = [System.Collections.Generic.HashSet[string]]::new(
            [string[]](@($group[$oid] | Where-Object { $_ }) + $target),
            [System.StringComparer]::OrdinalIgnoreCase)
        $group[$oid] = [string[]]@($merged)
    }
    return [PSCustomObject]@{ Group = $group; Known = $seen; Unread = $unread.ToArray() }
}
