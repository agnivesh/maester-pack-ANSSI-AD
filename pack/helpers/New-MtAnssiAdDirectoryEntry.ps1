function New-MtAnssiAdDirectoryEntry {
    <#
    .SYNOPSIS
    Builds the index entry of one user, computer or group.

    .DESCRIPTION
    Returns Kind, Item, Sid (the Value of the collected SID as text, empty when Maester could not
    read or decode it) and PrimaryGroupId: from PrimaryGroup for a user, from the collected
    object for a computer, $null for a group or when it was not read.

    .PARAMETER Kind
    User, Computer or Group.

    .PARAMETER Item
    The object as Maester collects it.

    .PARAMETER PrimaryGroup
    A hashtable from the distinguished name of each user to its primaryGroupID.

    .EXAMPLE
    New-MtAnssiAdDirectoryEntry -Kind User -Item $user -PrimaryGroup $map.PrimaryGroup

    Returns the entry.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory and changes no system state.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('User', 'Computer', 'Group')]
        [string] $Kind,

        [Parameter(Mandatory)]
        [object] $Item,

        [Parameter(Mandatory)]
        [hashtable] $PrimaryGroup
    )

    $primaryGroupId = $null
    if ($Kind -eq 'User') {
        $primaryGroupId = $PrimaryGroup[[string]$Item.DistinguishedName]
    } elseif ($Kind -eq 'Computer') {
        $primaryGroupId = $Item.PrimaryGroupId
    }
    return [pscustomobject]@{
        Kind           = $Kind
        Item           = $Item
        Sid            = [string]$Item.Sid.Value
        PrimaryGroupId = $primaryGroupId
    }
}
