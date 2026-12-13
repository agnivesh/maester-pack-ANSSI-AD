function Get-MtAnssiAdSiloGap {
    <#
    .SYNOPSIS
    Says what is wrong with the authentication silo of one privileged account, if anything.

    .DESCRIPTION
    ANSSI asks that every privileged account be a member of an enforced authentication policy silo
    and assigned to it (msDS-AssignedAuthNPolicySilo). Returns '' when a silo lists the account,
    is enforced and is the one assigned to it; otherwise the gap as text: 'Not in an enforced
    authentication silo' when no silo lists it (it could still be in an unenforced silo returned
    without its members, so the text claims no more), 'Silo not enforced' when no silo that lists
    it is enforced, whatever its assignment, or the gap of Get-MtAnssiAdSiloAssignmentGap.

    A silo returned without its members, unless it is known not to be enforced, could be the
    enforced silo of the account. It protects the account only when it is the one assigned to it,
    so the assignment then decides: the gap stays when the account has none, or another one.
    Returns $null when the gap cannot be judged: the account row or its assigned silo is unknown,
    or the members or the enforcement of its silo were not returned.

    .PARAMETER Account
    The privileged account.

    .PARAMETER Silo
    The silos of ConvertTo-MtAnssiAdSilo.

    .PARAMETER Row
    The row the pack read for the account with msDS-AssignedAuthNPolicySilo, or $null.

    .PARAMETER AssignmentReadable
    Whether the same read returned msDS-AssignedAuthNPolicySilo for another account.

    .EXAMPLE
    Get-MtAnssiAdSiloGap -Account $account -Silo $silos -Row $row -AssignmentReadable $true

    Returns '', the gap, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Silo,
        [AllowNull()] [object] $Row,
        [bool] $AssignmentReadable
    )

    $dn = [string]$Account.DistinguishedName
    $unread = @($Silo | Where-Object { $null -eq $_.Member -and $_.Enforced -ne 'FALSE' })
    $listing = @($Silo | Where-Object { $null -ne $_.Member -and $_.Member.Contains($dn) })
    if ($listing.Count -eq 0 -and $unread.Count -eq 0) {
        return 'Not in an enforced authentication silo'
    }
    $notOff = @($listing | Where-Object { $_.Enforced -ne 'FALSE' })
    if ($notOff.Count -eq 0 -and $unread.Count -eq 0) { return 'Silo not enforced' }
    return Get-MtAnssiAdSiloAssignmentGap -Listing $listing -Unread $unread -Row $Row `
        -AssignmentReadable $AssignmentReadable
}
