function Test-MtAnssiAdDelegationProtocolTransition {
    <#
    .SYNOPSIS
    ANSSI-AD-010: No account should have protocol transition to a domain controller.

    .DESCRIPTION
    Fails when a user or computer account has constrained delegation with protocol transition
    (TRUSTED_TO_AUTH_FOR_DELEGATION) to a domain controller service or to the krbtgt service, in
    its msDS-AllowedToDelegateTo attribute. Such an account can obtain tickets to a domain
    controller on behalf of any user, without that user authenticating, which leads to the
    compromise of the domain. Disabled accounts are reported too.

    The domain controllers come from Maester. Maester does not collect msDS-AllowedToDelegateTo,
    so the pack reads the accounts that have it itself, on the domain controller and with the TLS
    mode of Maester's connection, as the identity running Maester; the result names that
    identity.

    The test is skipped when the computers or domain controller entries were not read or are
    empty, when no domain controller is found, when the read fails, or when it finds nothing but
    the flags of an account that delegates to a privileged service were not read, or the read
    returned an account without its msDS-AllowedToDelegateTo values, unless its flags show that
    it has no protocol transition. It is skipped too when it finds nothing in List Object mode,
    which can hide accounts from the search.

    Corresponds to the ANSSI Active Directory checkpoint vuln_delegation_t2a4d.

    .EXAMPLE
    Test-MtAnssiAdDelegationProtocolTransition

    Returns $true when no account has such a delegation, $false when one has, and $null when the
    test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.010.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.010',
        Title = 'No account should have protocol transition to a domain controller',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDelegationProtocolTransition'

    $adState = Get-MtADDomainState -Categories @('Computers', 'DomainControllers', 'Configuration')
    $read = Get-MtAnssiAdDcDelegation -State $adState -ProtocolTransitionOnly
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $accounts = @($read.Account)
    $findings = @($accounts | Where-Object { $_.ProtocolTransition -eq $true })
    $unassessed = @($accounts | Where-Object { $null -eq $_.ProtocolTransition }).Count
    $gaps = @($read.UnreadText, $read.ForeignGap)
    if ($unassessed -gt 0) {
        $gaps += "$unassessed of $($accounts.Count) accounts with constrained delegation to a " +
        'domain controller or to krbtgt could not be assessed: their userAccountControl was ' +
        'not read.'
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gapText = @(@($gaps) + $listObject.Gap | Where-Object { $_ }) -join ' '
    $limit = Get-MtAnssiAdListContentsLimit
    $readNote = "$limit $($read.ReadNote) $($listObject.Note)".Trim()
    Write-Verbose "Accounts with protocol transition to a privileged service: $($findings.Count)"

    if ($findings.Count -eq 0 -and $gapText) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$gapText $readNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            'No account has constrained delegation with protocol transition to a domain ' +
            "controller or to krbtgt. $readNote")
        return $true
    }

    $table = Format-MtAnssiAdDelegationTable -Account $findings
    $note = if ($gapText) { " $gapText" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) accounts have constrained delegation with protocol transition to a " +
        'domain controller or to krbtgt. They can obtain tickets to a domain controller on ' +
        "behalf of any user and take over the domain.$note $readNote`n`n$table")
    return $false
}
