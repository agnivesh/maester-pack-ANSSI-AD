function Get-MtAnssiAdDmsaRule {
    <#
    .SYNOPSIS
    Returns the rights that ANSSI-style checks of BadSuccessor look for.

    .DESCRIPTION
    The rows have the form of those of Get-MtAnssiAdAceRule, all of level 2 (so that a finding is
    High). For Container, the places where a dMSA can be created: an entry to create child
    objects with no object type (CreateAnyChild, which takes every class) or with the class of the
    dMSA (CreateDmsa), and control of the container, since the right to change its permissions or
    owner gives the rest: GenericAll, WriteDacl and WriteOwner, which come first since the first
    matching row names an entry (full control also holds the right to create children). For Dmsa,
    an existing dMSA: the same control, writing every attribute (GenericWrite), and writing
    msDS-ManagedAccountPrecededByLink (WriteDmsaLink) or msDS-DelegatedMSAState (WriteDmsaState),
    the two that make a dMSA the successor of an account. A row of an attribute whose GUID is
    empty is left out.

    .PARAMETER For
    Container or Dmsa.

    .PARAMETER ClassGuid
    The schemaIDGUID of msDS-DelegatedManagedServiceAccount.

    .PARAMETER LinkGuid
    The schemaIDGUID of msDS-ManagedAccountPrecededByLink.

    .PARAMETER StateGuid
    The schemaIDGUID of msDS-DelegatedMSAState.

    .PARAMETER Parent
    The classes whose objects can hold a dMSA (Read-MtAnssiAdDmsaSchema). The rows of a container
    are limited to them: an entry that is only for the users or groups below, or for the group
    policy containers, gives no right to create a dMSA. Without it the rows fit every class.

    .EXAMPLE
    Get-MtAnssiAdDmsaRule -For Container -ClassGuid $class -LinkGuid '' -StateGuid ''

    Returns the rows for the containers.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [ValidateSet('Container', 'Dmsa')] [string] $For,
        [Parameter(Mandatory)] [string] $ClassGuid,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $LinkGuid,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $StateGuid,
        [AllowEmptyCollection()] [string[]] $Parent = @()
    )

    $control = 'GenericAll', 'WriteDacl', 'WriteOwner'
    if ($For -eq 'Dmsa') { $control += 'GenericWrite' }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-MtAnssiAdAceRule | Where-Object { $_.Control -in $control })) {
        $rows.Add(@($row.Control, $row.Mask, $row.ObjectType))
    }
    $specific = @(
        , @('Container', 'CreateAnyChild', 0x1, 'any')
        , @('Container', 'CreateDmsa', 0x1, $ClassGuid)
        , @('Dmsa', 'WriteDmsaLink', 0x20, $LinkGuid)
        , @('Dmsa', 'WriteDmsaState', 0x20, $StateGuid)
    )
    foreach ($row in $specific | Where-Object { $_[0] -eq $For -and $_[3] }) {
        $type = if ($row[3] -eq 'any') { '' } else { $row[3] }
        $rows.Add(@($row[1], $row[2], $type))
    }
    $class = $null
    if ($For -eq 'Container' -and $Parent.Count -gt 0) {
        $class = [System.Collections.Generic.HashSet[string]]::new([string[]]$Parent,
            [System.StringComparer]::OrdinalIgnoreCase)
    }
    foreach ($row in $rows) {
        [PSCustomObject]@{
            Control = $row[0]; Level = 2; Mask = [uint32]$row[1]; ObjectType = $row[2]
            Class = $class; IgnoreType = $null
        }
    }
}
