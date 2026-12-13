function Get-MtAnssiAdObjectRule {
    <#
    .SYNOPSIS
    Returns the dangerous rights on objects that are not accounts, groups or policies.

    .DESCRIPTION
    The rows of Get-MtAnssiAdAceRule that matter on any object: full control, changing the
    permissions or the owner, writing every attribute, every extended right, and creating child
    objects. Rows for one right that matters on an object type can be added.

    .PARAMETER Extra
    The rights to add, each a hashtable with Control, Level, Mask and ObjectType.

    .EXAMPLE
    Get-MtAnssiAdObjectRule -Extra @{ Control = 'X'; Level = 1; Mask = 0x20; ObjectType = $guid }

    Returns the rows to give to Get-MtAnssiAdAceControl.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowEmptyCollection()]
        [hashtable[]] $Extra = @()
    )

    $general = 'GenericAll', 'WriteDacl', 'WriteOwner', 'GenericWrite', 'AllExtendedRights',
    'CreateChild'
    Get-MtAnssiAdAceRule | Where-Object { $_.Control -in $general }
    foreach ($row in $Extra) {
        [PSCustomObject]@{
            Control = $row.Control; Level = $row.Level; Mask = [uint32]$row.Mask
            ObjectType = $row.ObjectType; Class = $null; IgnoreType = $null
        }
    }
}
