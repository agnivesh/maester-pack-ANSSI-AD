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

function Read-MtAnssiAdSiloData {
    <#
    .SYNOPSIS
    Reads the authentication policy silos of the forest and the silo assigned to each account.

    .DESCRIPTION
    Reads every object below CN=AuthN Policy Configuration,CN=Services of the configuration
    partition, with name, msDS-AuthNPolicySiloEnforced and msDS-AuthNPolicySiloMembers, and picks
    the silos by class after the search (Read-MtAnssiAdObject). A silo can only be below CN=AuthN
    Silos there: an object that hides its class in that place, or the container itself, may be a
    silo with any member. It is added without values, so that an account assigned to it is not
    assessed. Then reads msDS-AssignedAuthNPolicySilo of the accounts by distinguished name.

    Returns Reason (the sentence to skip with when the configuration naming context is unknown or
    a read fails), Silo (ConvertTo-MtAnssiAdSilo), HiddenCount, the number of these hidden
    objects, and Row.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Account
    The privileged accounts.

    .EXAMPLE
    Read-MtAnssiAdSiloData -State $adState -Account $accounts

    Returns Reason, Silo, HiddenCount and Row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account
    )

    $result = [pscustomobject]@{ Reason = $null; Silo = @(); Row = @(); HiddenCount = 0 }
    $configuration = [string]$State.RootDSE.ConfigurationNamingContext
    if (-not $configuration) {
        $result.Reason = 'The configuration naming context was not returned by Maester, so the ' +
        'authentication policy silos cannot be read.'
        return $result
    }
    $base = "CN=AuthN Policy Configuration,CN=Services,$configuration"
    $read = Read-MtAnssiAdObject -State $State -Subject 'authentication policy silos' `
        -SearchBase $base `
        -Class 'msDS-AuthNPolicySilo' -Attribute 'name', 'objectClass',
    'msDS-AuthNPolicySiloEnforced', 'msDS-AuthNPolicySiloMembers'
    $result.Reason = $read.Reason
    if ($result.Reason) { return $result }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-AssignedAuthNPolicySilo' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The silos assigned to the accounts' -SafeIdentity $context.SafeIdentity
        return $result
    }
    $hidden = @($read.Hidden | Where-Object {
            ",$($_.DistinguishedName)".EndsWith(",CN=AuthN Silos,$base", 'OrdinalIgnoreCase') } |
            ForEach-Object {
            [pscustomobject]@{ DistinguishedName = $_.DistinguishedName; Attribute = @{} } })
    $result.HiddenCount = $hidden.Count
    $result.Silo = @(ConvertTo-MtAnssiAdSilo -Row (@($read.Row) + $hidden))
    return $result
}

function Select-MtAnssiAdSiloGap {
    <#
    .SYNOPSIS
    Splits privileged accounts by their authentication silo: a gap, none, or not assessed.

    .DESCRIPTION
    Joins each account to the row the pack read for it (msDS-AssignedAuthNPolicySilo), by
    distinguished name without regard to case, and judges it with Get-MtAnssiAdSiloGap. Returns
    Finding (the accounts with a gap, each with a Gap property added), Unassessed and Inferred
    (the number of findings returned without the attribute and reported as not assigned, because
    the same read returned it for another account).

    .PARAMETER Account
    The privileged accounts.

    .PARAMETER Silo
    The silos of ConvertTo-MtAnssiAdSilo.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with msDS-AssignedAuthNPolicySilo.

    .EXAMPLE
    Select-MtAnssiAdSiloGap -Account $accounts -Silo $silos -Row $rows

    Returns Finding, Unassessed and Inferred.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Silo,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $readable = @($Row | Where-Object {
            @($_.Attribute['msDS-AssignedAuthNPolicySilo'])[0] }).Count -gt 0
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $gap = Get-MtAnssiAdSiloGap -Account $item -Silo $Silo `
            -Row $rowByDn[[string]$item.DistinguishedName] -AssignmentReadable $readable
        if ($null -eq $gap) {
            $unassessed++
        } elseif ($gap) {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName Gap -NotePropertyValue $gap -PassThru))
        }
    }
    return [pscustomobject]@{
        Finding    = $finding.ToArray()
        Unassessed = $unassessed
        Inferred   = @($finding | Where-Object { $_.Gap -eq 'Not assigned to a silo' }).Count
    }
}
