function Get-MtAnssiAdDirectoryIndex {
    <#
    .SYNOPSIS
    Indexes the users, computers and groups by distinguished name, SID and primary group.

    .DESCRIPTION
    Each object becomes an entry with Kind (User, Computer or Group), Item (the object as Maester
    collects it), Sid (text, empty when it was not read) and PrimaryGroupId. A user takes its
    primary group from PrimaryGroup (the pack reads it; Maester does not collect it); a computer
    takes it from Maester's data.

    Returns ByDn and BySid (hashtables whose keys ignore case), ByPrimaryGroup (from the SID of a
    group of the domain to the entries whose primary group it is) and UnknownPrimaryGroup (the
    user and computer entries whose primary group was not read: any of them could be a member
    of a privileged group through it) and NoSidGroup (the group entries whose SID was not read).

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .PARAMETER PrimaryGroup
    A hashtable from the distinguished name of each user to its primaryGroupID.

    .PARAMETER DomainSid
    The SID of the domain, which a primaryGroupID completes into the SID of the group.

    .EXAMPLE
    Get-MtAnssiAdDirectoryIndex -User $users -Computer $computers -Group $groups `
        -PrimaryGroup $map.PrimaryGroup -DomainSid $sid

    Returns the index.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)]
        [hashtable] $PrimaryGroup,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $index = @{
        ByDn                = @{}
        BySid               = @{}
        ByPrimaryGroup      = @{}
        UnknownPrimaryGroup = [System.Collections.Generic.List[object]]::new()
        NoSidGroup          = [System.Collections.Generic.List[object]]::new()
    }
    foreach ($set in @(@('User', $User), @('Computer', $Computer), @('Group', $Group))) {
        foreach ($item in $set[1]) {
            if ($null -eq $item) { continue }
            $entry = New-MtAnssiAdDirectoryEntry -Kind $set[0] -Item $item `
                -PrimaryGroup $PrimaryGroup
            Add-MtAnssiAdDirectoryEntry -Index $index -Entry $entry -DomainSid $DomainSid
        }
    }
    return $index
}
