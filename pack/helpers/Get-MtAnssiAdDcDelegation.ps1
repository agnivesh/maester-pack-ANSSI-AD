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
    without msDS-AllowedToDelegateTo values (Format-MtAnssiAdUnreadDelegation; empty when there
    are none) and ReadNote says how the pack read them.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER ProtocolTransitionOnly
    Leaves the accounts known to have no protocol transition out of UnreadText.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, to find the delegations to a service of any
    privileged account too (Add-MtAnssiAdPrivilegedTarget). Without it only those to a domain
    controller or to krbtgt are found.

    .EXAMPLE
    $read = Get-MtAnssiAdDcDelegation -State $adState

    Returns the accounts that delegate to a privileged service, or the reason to skip.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [switch] $ProtocolTransitionOnly,

        [AllowNull()]
        [object] $Privileged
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
    $result.UnreadText = Format-MtAnssiAdUnreadDelegation -Row $rows `
        -ProtocolTransitionOnly:$ProtocolTransitionOnly
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) accounts with constrained delegation"
    return Add-MtAnssiAdPrivilegedTarget -Result $result -Row $rows -Controller $controllers `
        -Privileged $Privileged
}
