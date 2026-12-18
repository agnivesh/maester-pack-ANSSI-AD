function Get-MtAnssiAdGhostDelegation {
    <#
    .SYNOPSIS
    Reads the constrained delegations of the domain and finds the targets that no account holds.

    .DESCRIPTION
    Reads with the pack's own search every account with msDS-AllowedToDelegateTo, the table of
    service class aliases (Read-MtAnssiAdSpnMapping), whether the domain is the only one of its
    forest (Get-MtAnssiAdForestDomainSid), and which of the targets and their HOST aliases an
    account of the domain holds (Read-MtAnssiAdRegisteredSpn, a few searches for all accounts).

    Returns Reason (why to skip: the data was not returned or a search failed), Account
    (Get-MtAnssiAdGhostAccount), Total (the accounts that delegate), Unread (rows returned without
    a target), SingleDomain, MappingReason and ReadNote.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Configuration categories.

    .EXAMPLE
    $read = Get-MtAnssiAdGhostDelegation -State $adState

    Returns the accounts, or the reason to skip.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $State
    )

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); Total = 0; Unread = 0; SingleDomain = $false
        MappingReason = ''; ForestReason = ''; ReadNote = ''
    }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter '(msDS-AllowedToDelegateTo=*)' -Attribute 'sAMAccountName', 'objectClass',
            'userAccountControl', 'msDS-AllowedToDelegateTo')
        $forest = Get-MtAnssiAdForestDomainSid -State $State
        $map = Read-MtAnssiAdSpnMapping -State $State
        $alias = if ($null -ne $map.Mapping) { $map.Mapping } else { @{} }
        $names = @($rows | ForEach-Object { $_.Attribute['msDS-AllowedToDelegateTo'] } |
                Where-Object { $_ } | ForEach-Object {
                    Get-MtAnssiAdSpnCandidate -ServicePrincipalName $_ -Mapping $alias
                    Get-MtAnssiAdSpnCandidate -ServicePrincipalName $_ -Mapping $alias -Bare
                    Get-MtAnssiAdSpnCandidate -ServicePrincipalName $_ -Mapping $alias -Dotted })
        $held = Read-MtAnssiAdRegisteredSpn -Evidence $State.ProtocolEvidence -Name $names
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -SafeIdentity $context.SafeIdentity `
            -Subject 'The constrained delegations and the service principal names'
        return $result
    }
    $dnsRoot = [string]$State.Domain.DnsRoot
    if (-not $dnsRoot) {
        $result.Reason = 'The DNS name of the domain was not returned, so the hosts of the ' +
        'delegation targets cannot be placed.'
        return $result
    }
    $result.SingleDomain = -not $forest.Reason -and @($forest.Sid).Count -eq 1
    $result.ForestReason = $forest.Reason
    $result.MappingReason = $map.Reason
    $result.Account = @(Get-MtAnssiAdGhostAccount -Row $rows -Registered $held `
            -Mapping $map.Mapping -DnsRoot $dnsRoot `
            -SingleDomain $result.SingleDomain)
    $result.Total = $result.Account.Count
    $result.Unread = $rows.Count - $result.Total
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) accounts with constrained delegation"
    return $result
}
