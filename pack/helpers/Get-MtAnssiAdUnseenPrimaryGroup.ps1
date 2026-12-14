function Get-MtAnssiAdUnseenPrimaryGroup {
    <#
    .SYNOPSIS
    Adds the accounts whose primary group is one of some groups that the run did not search for.

    .DESCRIPTION
    The run reads the users by their class and searches for the primary groups of the groups that
    it walked. For a group found later, an account that hides its class is still missing. This
    searches for the accounts of the given groups by primaryGroupID alone
    (Search-MtAnssiAdPrimaryMember). A group whose SID was not read is left out.

    Returns a copy of PrimaryGroup with these accounts. The table that the other checks of the
    run share is not changed. Throws when the search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The index entries of the groups, with Item and Sid.

    .EXAMPLE
    Get-MtAnssiAdUnseenPrimaryGroup -Context $context -Entry $entry

    Returns a hashtable from distinguished names to primary group IDs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Entry
    )

    $group = @(foreach ($item in $Entry) {
            [pscustomobject]@{
                DistinguishedName = [string]$item.Item.DistinguishedName
                Sid               = [pscustomobject]@{ Value = $item.Sid }
            }
        })
    $state = [pscustomobject]@{
        Domain           = [pscustomobject]@{
            DomainSID = [pscustomobject]@{ Value = $Context.DomainSid } }
        Groups           = $group
        ProtocolEvidence = $Context.Evidence
    }
    $primaryGroup = $Context.Privileged.PrimaryGroup.Clone()
    foreach ($row in Search-MtAnssiAdPrimaryMember -State $state `
            -GroupDn @($group.DistinguishedName)) {
        $dn = $row.DistinguishedName
        if ($null -eq $primaryGroup[$dn]) { $primaryGroup[$dn] = $row.PrimaryGroupId }
    }
    return $primaryGroup
}
