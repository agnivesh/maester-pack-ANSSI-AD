function Get-MtAnssiAdGroupTokenState {
    <#
    .SYNOPSIS
    Tells whether a group enters the access token of its members.

    .DESCRIPTION
    Only security groups do. Returns 'Yes' for a security group, 'No' for a distribution group and
    'Unknown' when the type of the group was not read: Maester then gives Distribution with the
    scope Unknown, while every group that was read has a scope.

    .PARAMETER Group
    The group, as collected for the Groups category, or $null.

    .EXAMPLE
    Get-MtAnssiAdGroupTokenState -Group $index.ByDn[$dn].Item

    Returns 'Yes', 'No' or 'Unknown'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Group
    )

    if ($Group.GroupScope -notin 'DomainLocal', 'Global', 'Universal') { return 'Unknown' }
    if ($Group.GroupCategory -eq 'Security') { return 'Yes' }
    return 'No'
}
