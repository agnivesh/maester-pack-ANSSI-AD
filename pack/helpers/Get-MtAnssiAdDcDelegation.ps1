function Get-MtAnssiAdDcDelegation {
    <#
    .SYNOPSIS
    Reads the constrained delegations of the domain and keeps those to a domain controller or to
    krbtgt.

    .DESCRIPTION
    Shared by ANSSI-AD-008 and ANSSI-AD-010. Finds the domain controllers among the collected
    computers, then reads with the pack's own search every account that has
    msDS-AllowedToDelegateTo, with sAMAccountName, objectClass and userAccountControl, as the
    identity running Maester. Returns Reason, Account, UnreadText and ReadNote: Reason is the
    sentence to skip with when the computers or the domain controller entries are missing or
    empty, no domain controller is found, or the read fails; otherwise Account holds the objects
    of Get-MtAnssiAdPrivilegedDelegation, UnreadText counts the accounts the search returned
    without msDS-AllowedToDelegateTo values (empty when there are none) and ReadNote says how the
    pack read them. The filter matches only accounts with a value the identity can read, so such
    a row is unread data: it is never taken for an account without delegation.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .EXAMPLE
    $read = Get-MtAnssiAdDcDelegation -State $adState

    Returns the accounts that delegate to a privileged service, or the reason to skip.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Reason = $null; Account = @(); UnreadText = ''; ReadNote = '' }
    $categories = @('Computers', 'DomainControllers')
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name $categories
    if (-not $result.Reason) {
        $result.Reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $categories
    }
    if ($result.Reason) { return $result }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    if ($controllers.Count -eq 0) {
        $result.Reason = 'No domain controller computer account was found in the collected data.'
        return $result
    }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter '(msDS-AllowedToDelegateTo=*)' -Attribute 'sAMAccountName', 'objectClass',
                'userAccountControl', 'msDS-AllowedToDelegateTo')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The constrained delegations' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $result.Account = @(Get-MtAnssiAdPrivilegedDelegation -Row $rows -Controller $controllers)
    $unread = 0
    foreach ($row in $rows) {
        $targets = @($row.Attribute['msDS-AllowedToDelegateTo'] | Where-Object { $_ })
        if ($targets.Count -eq 0) { $unread++ }
    }
    if ($unread -gt 0) {
        $result.UnreadText = "$unread of $($rows.Count) accounts returned by the search " +
        'for constrained delegation could not be assessed: their msDS-AllowedToDelegateTo values ' +
        'were not returned.'
    }
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) accounts with constrained delegation"
    return $result
}
