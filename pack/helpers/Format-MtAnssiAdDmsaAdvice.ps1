function Format-MtAnssiAdDmsaAdvice {
    <#
    .SYNOPSIS
    Explains what to change for each kind of right that ANSSI-AD-101 found.

    .DESCRIPTION
    A delegation to create objects in an organizational unit is common, and the usual cause is the
    right to create all child objects, which includes delegated managed service accounts. Returns
    one line for each control present, as a markdown list, with what the right allows and what to
    do. Returns an empty string for no control.

    .PARAMETER Control
    The Control values of the rows of Get-MtAnssiAdAceControl; Owner is the owner of an object.

    .EXAMPLE
    Format-MtAnssiAdDmsaAdvice -Control 'CreateAnyChild'

    Returns the line that tells to replace "create all child objects" by named classes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Control
    )

    $advice = [ordered]@{
        CreateAnyChild = 'creating all child objects includes dMSAs: give only the classes the ' +
        'delegation needs, such as computer, user or group (Delegation of Control wizard, ' +
        '"Create selected objects in this folder", or dsacls).'
        CreateDmsa     = 'creating msDS-DelegatedManagedServiceAccount objects: remove the entry.'
        GenericAll     = 'full control includes creating dMSAs: reduce it to the rights needed.'
        WriteDacl      = 'changing the permissions lets the holder grant any right: remove it.'
        WriteOwner     = 'taking ownership lets the holder change the permissions: remove it.'
        Owner          = 'the owner can change the permissions: set the owner to Domain Admins ' +
        'or another privileged group.'
        GenericWrite   = 'writing all attributes of a dMSA includes the link to the account it ' +
        'succeeds: remove it.'
        WriteDmsaLink  = 'writing msDS-ManagedAccountPrecededByLink chooses the account the dMSA ' +
        'succeeds: remove it.'
        WriteDmsaState = 'writing msDS-DelegatedMSAState marks the migration as done: remove it.'
    }
    $lines = foreach ($key in $advice.Keys) {
        if ($key -in $Control) { "- ${key}: $($advice[$key])" }
    }
    return ($lines -join "`n")
}
