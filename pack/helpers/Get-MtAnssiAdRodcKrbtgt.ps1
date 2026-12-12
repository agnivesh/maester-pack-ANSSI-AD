function Get-MtAnssiAdRodcKrbtgt {
    <#
    .SYNOPSIS
    Finds the krbtgt accounts of read-only domain controllers and tells whether one is linked.

    .DESCRIPTION
    Each read-only domain controller (RODC) has its own krbtgt account, named krbtgt_ followed by
    a number, and its computer account points to it through msDS-KrbTgtLink. Returns one object
    per user whose sAMAccountName is krbtgt_ followed by digits only (without regard to case),
    with IsOrphan true when no link names its distinguished name. The built-in krbtgt account
    has no suffix and is not returned, nor is any other name such as krbtgt_app.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER LinkedDn
    The values of msDS-KrbTgtLink of the computers: the distinguished names that are linked.

    .EXAMPLE
    Get-MtAnssiAdRodcKrbtgt -User $adState.Users -LinkedDn $links

    Returns the krbtgt_ accounts, each with IsOrphan.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $LinkedDn
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $linked = @{}
    foreach ($dn in $LinkedDn) {
        if ($dn) { $linked[$dn] = $true }
    }

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $User) {
        if (([string]$item.SamAccountName) -notmatch '^krbtgt_[0-9]+\z') { continue }

        $found.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.SamAccountName
                Enabled           = $item.Enabled
                Created           = $item.Created
                PasswordLastSet   = $item.PasswordLastSet
                IsOrphan          = -not $linked.ContainsKey([string]$item.DistinguishedName)
            })
    }
    return $found.ToArray()
}
