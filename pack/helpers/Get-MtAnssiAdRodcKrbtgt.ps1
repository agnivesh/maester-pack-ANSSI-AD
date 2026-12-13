function Get-MtAnssiAdRodcKrbtgt {
    <#
    .SYNOPSIS
    Finds the krbtgt accounts of read-only domain controllers and tells whether one is linked.

    .DESCRIPTION
    Each read-only domain controller (RODC) has its own krbtgt account, named krbtgt_ followed by
    a number, and its computer account points to it through msDS-KrbTgtLink. Returns one object
    per user whose sAMAccountName is krbtgt_ followed by digits only (without regard to case),
    with IsOrphan true when no RODC links to it, IsLinkUnread true when it cannot be told because
    the flags of an account that links to it were not read (IsOrphan is then false), and Holder,
    the accounts that link to it without being an RODC. The built-in krbtgt account
    has no suffix and is not returned, nor is any other name such as krbtgt_app.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Link
    The table returned by Get-MtAnssiAdKrbtgtLink.

    .EXAMPLE
    Get-MtAnssiAdRodcKrbtgt -User $adState.Users -Link $links

    Returns the krbtgt_ accounts, each with IsOrphan, IsLinkUnread and Holder.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [Parameter(Mandatory)]
        [hashtable] $Link
    )

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $User) {
        if (([string]$item.SamAccountName) -notmatch '^krbtgt_[0-9]+\z') { continue }

        $state = $Link[[string]$item.DistinguishedName]
        $found.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.SamAccountName
                Enabled           = $item.Enabled
                Created           = $item.Created
                PasswordLastSet   = $item.PasswordLastSet
                IsOrphan          = -not ($state.Rodc -or $state.Unread)
                IsLinkUnread      = [bool]($state.Unread -and -not $state.Rodc)
                Holder            = @($state.Other | Where-Object { $_ })
            })
    }
    return $found.ToArray()
}
