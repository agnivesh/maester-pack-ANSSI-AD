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

    The container CN=OID is an object of the same class, but no policy: its
    msPKI-Cert-Template-OID holds the base OID of the forest and may be missing. It is left out
    when it returned its class and has no link; with a link or a hidden class it counts as any
    other object.

    .PARAMETER OidObject
    The objects of the OID container, with msPKI-Cert-Template-OID and msDS-OIDToGroupLink in
    their Attribute table.

    .PARAMETER ContainerDn
    The distinguished name of the OID container, compared without regard to case.

    .EXAMPLE
    Get-MtAnssiAdOidGroupLink -OidObject $read.Oid

    Returns Group and Unread.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $OidObject,

        [string] $ContainerDn = ''
    )

    $group = @{}
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $unread = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $OidObject) {
        $attribute = $item.Attribute ?? @{}
        $oid = [string]@($attribute['msPKI-Cert-Template-OID'])[0]
        $target = @($attribute['msDS-OIDToGroupLink'] | Where-Object { $_ })
        $problem = Get-MtAnssiAdOidObjectProblem -OidObject $item -ContainerDn $ContainerDn
        if ($problem) {
            $unread.Add([PSCustomObject]@{
                    DistinguishedName = $item.DistinguishedName; Name = $item.Name
                    Problem           = $problem })
            continue
        }
        if ($oid) { $null = $seen.Add($oid) }
        if ($target.Count -eq 0) { continue }
        $merged = [System.Collections.Generic.HashSet[string]]::new(
            [string[]](@($group[$oid] | Where-Object { $_ }) + $target),
            [System.StringComparer]::OrdinalIgnoreCase)
        $group[$oid] = [string[]]@($merged)
    }
    return [PSCustomObject]@{ Group = $group; Known = $seen; Unread = $unread.ToArray() }
}
