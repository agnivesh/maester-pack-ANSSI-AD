function Get-MtAnssiAdSiloGap {
    <#
    .SYNOPSIS
    Says what is wrong with the authentication silo of one privileged account, if anything.

    .DESCRIPTION
    ANSSI asks that every privileged account be a member of an enforced authentication policy
    silo and assigned to it (msDS-AssignedAuthNPolicySilo). Returns '' when a silo lists the
    account, is enforced and is the one assigned to it; otherwise the gap as text: 'Not a member
    of an authentication silo', 'Silo not enforced' or 'Assigned to another silo'. Returns $null
    when the gap cannot be judged: the account row or its assigned silo was not returned, a silo
    that lists it was returned without its enforcement, or the account is in no silo but a silo
    was returned without its members.

    .PARAMETER Account
    The privileged account.

    .PARAMETER Silo
    The silos of ConvertTo-MtAnssiAdSilo.

    .PARAMETER Row
    The row the pack read for the account with msDS-AssignedAuthNPolicySilo, or $null.

    .EXAMPLE
    Get-MtAnssiAdSiloGap -Account $account -Silo $silos -Row $row

    Returns '', the gap, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Silo,
        [AllowNull()] [object] $Row
    )

    $dn = [string]$Account.DistinguishedName
    $listing = @($Silo | Where-Object { $null -ne $_.Member -and $_.Member.Contains($dn) })
    if ($listing.Count -eq 0) {
        if (@($Silo | Where-Object { $null -eq $_.Member }).Count -gt 0) { return $null }
        return 'Not a member of an authentication silo'
    }
    if ($null -eq $Row) { return $null }
    $assigned = [string]@($Row.Attribute['msDS-AssignedAuthNPolicySilo'])[0]
    if (-not $assigned) { return $null }
    $silo = @($listing | Where-Object { $_.DistinguishedName -eq $assigned })
    if ($silo.Count -eq 0) { return 'Assigned to another silo' }
    $gapByState = @{ 'TRUE' = ''; 'FALSE' = 'Silo not enforced' }
    return $gapByState[[string]$silo[0].Enforced]
}
