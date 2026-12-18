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
    their groups are merged), and Unread: one row with Problem for each object that hides its class, and
    for each that has a link but no policy OID, since such a link cannot be matched to a template.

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
    $unread = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $OidObject) {
        $attribute = $item.Attribute ?? @{}
        $oid = [string]@($attribute['msPKI-Cert-Template-OID'])[0]
        $target = @($attribute['msDS-OIDToGroupLink'] | Where-Object { $_ })
        $problem = ''
        if (@($item.ObjectClass).Count -eq 0) {
            $problem = 'The class of the object was not returned, so a link cannot be excluded.'
        } elseif ($target.Count -gt 0 -and -not $oid) {
            $problem = 'It links a group, but its policy OID was not returned.'
        }
        if ($problem) {
            $unread.Add([PSCustomObject]@{
                    DistinguishedName = $item.DistinguishedName; Name = $item.Name
                    Problem           = $problem })
        } elseif ($target.Count -gt 0) {
            $known = @($group[$oid] | Where-Object { $_ }) + $target
            $merged = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]$known, [System.StringComparer]::OrdinalIgnoreCase)
            $group[$oid] = [string[]]@($merged)
        }
    }
    return [PSCustomObject]@{ Group = $group; Unread = $unread.ToArray() }
}
