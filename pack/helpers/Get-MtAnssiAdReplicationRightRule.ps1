function Get-MtAnssiAdReplicationRightRule {
    <#
    .SYNOPSIS
    Returns the rights that ANSSI-AD-086 looks for on the roots of the naming contexts.

    .DESCRIPTION
    The rows have the form of those of Get-MtAnssiAdAceRule and replace them for one check:
    the extended right DS-Install-Replica (9923a32a-3607-11d2-b9be-0000f87a36b2), "Add/Remove
    Replica In Domain", and DS-Replication-Manage-Topology (1131f6ac-9c07-11d1-f79f-00c04fc2dcd2),
    "Manage Replication Topology", each with the access mask bit of a control access right
    (0x100). An entry for all extended rights, without object type, holds both and is the row
    AllExtendedRights, as in Get-MtAnssiAdAceRule; so is full control, whose generic bit holds
    them too. An entry with another object type holds neither.

    The level of every row is 3, so that the severity of the check is Medium: ANSSI lists this
    point as a warning of grade 2, below a vulnerability.

    .EXAMPLE
    Get-MtAnssiAdReplicationRightRule

    Returns the four rows, in matching order.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $rows = @(
        , @('InstallReplica', 0x100, '9923a32a-3607-11d2-b9be-0000f87a36b2')
        , @('ManageTopology', 0x100, '1131f6ac-9c07-11d1-f79f-00c04fc2dcd2')
        , @('AllExtendedRights', 0x100, '')
        , @('AllExtendedRights', 0x10000000, '')
    )
    foreach ($row in $rows) {
        [PSCustomObject]@{
            Control    = $row[0]
            Level      = 3
            Mask       = [uint32]$row[1]
            ObjectType = $row[2]
            Class      = $null
            IgnoreType = $null
        }
    }
}
