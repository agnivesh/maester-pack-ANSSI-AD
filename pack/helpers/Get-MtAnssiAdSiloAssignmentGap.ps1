function Get-MtAnssiAdSiloAssignmentGap {
    <#
    .SYNOPSIS
    Says what is wrong with the silo assigned to an account that a silo lists, or may list.

    .DESCRIPTION
    Returns '' when one of the silos that list the account is assigned to it and enforced;
    otherwise 'Not assigned to a silo', 'Assigned to another silo' ('Assigned to a silo that does
    not protect it' when no silo is known to list the account) or 'Silo not enforced'. An
    account returned without msDS-AssignedAuthNPolicySilo is reported as not assigned only when
    AssignmentReadable says that the same read returned the attribute for another account.
    Returns $null when the gap cannot be judged.

    .PARAMETER Listing
    The silos that list the account; none when only Unread could.

    .PARAMETER Unread
    The silos returned without their members that may be enforced: an account assigned to one of
    them cannot be judged.

    .PARAMETER Row
    The row the pack read for the account with msDS-AssignedAuthNPolicySilo, or $null.

    .PARAMETER AssignmentReadable
    Whether the same read returned msDS-AssignedAuthNPolicySilo for another account.

    .EXAMPLE
    Get-MtAnssiAdSiloAssignmentGap -Listing $listing -Unread @() -Row $row `
        -AssignmentReadable $true

    Returns '', the gap, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Listing,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Unread,
        [AllowNull()] [object] $Row,
        [bool] $AssignmentReadable
    )

    if ($null -eq $Row) { return $null }
    $assigned = [string]@($Row.Attribute['msDS-AssignedAuthNPolicySilo'])[0]
    if (-not $assigned) {
        if ($AssignmentReadable) { return 'Not assigned to a silo' }
        return $null
    }
    if (@($Unread | Where-Object { $_.DistinguishedName -eq $assigned }).Count -gt 0) {
        return $null
    }
    if ($Listing.Count -eq 0) { return 'Assigned to a silo that does not protect it' }
    $silo = @($Listing | Where-Object { $_.DistinguishedName -eq $assigned })
    if ($silo.Count -eq 0) { return 'Assigned to another silo' }
    $gapByState = @{ 'TRUE' = ''; 'FALSE' = 'Silo not enforced' }
    return $gapByState[[string]$silo[0].Enforced]
}
