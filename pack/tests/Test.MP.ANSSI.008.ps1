function Test-MtAnssiAdDelegationToPrivilegedService {
    <#
    .SYNOPSIS
    ANSSI-AD-008: No account should have constrained delegation to a domain controller.

    .DESCRIPTION
    Fails when a user or computer account has constrained delegation to a domain controller
    service or to the krbtgt service, in its msDS-AllowedToDelegateTo attribute. Such an account
    can obtain tickets to a domain controller on behalf of other users, which leads to the
    compromise of the domain. Disabled accounts and accounts that also have protocol transition
    are reported too; ANSSI-AD-010 reports the latter on their own.

    A service is privileged here when it runs on a domain controller of the domain or is the
    krbtgt service; other privileged servers are not recognized.

    The domain controllers come from Maester. Maester does not collect msDS-AllowedToDelegateTo,
    so the pack reads the accounts that have it itself, on the domain controller and with the TLS
    mode of Maester's connection, as the identity running Maester; the result names that
    identity.

    The test is skipped when the computers or domain controller entries were not read or are
    empty, when no domain controller is found, when the read fails, or when it finds nothing but
    the read returned an account without its msDS-AllowedToDelegateTo values.

    Corresponds to the ANSSI Active Directory checkpoint vuln_delegation_a2d2.

    .EXAMPLE
    Test-MtAnssiAdDelegationToPrivilegedService

    Returns $true when no account has such a delegation, $false when one has, and $null when the
    test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdDelegationToPrivilegedService
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.008',
        Title = 'No account should have constrained delegation to a domain controller',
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

    Write-Verbose 'Starting Test-MtAnssiAdDelegationToPrivilegedService'

    $adState = Get-MtADDomainState -Categories @('Computers', 'DomainControllers')
    $read = Get-MtAnssiAdDcDelegation -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @($read.Account)
    Write-Verbose "Accounts with constrained delegation to a privileged service: $($findings.Count)"
    if ($findings.Count -eq 0 -and $read.UnreadText) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($read.UnreadText) $($read.ReadNote)")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            'No account has constrained delegation to a domain controller or to krbtgt. ' +
            $read.ReadNote)
        return $true
    }

    $table = Format-MtAnssiAdDelegationTable -Account $findings
    $note = if ($read.UnreadText) { " $($read.UnreadText)" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) accounts have constrained delegation to a domain controller or to " +
        'krbtgt. They can obtain tickets to a domain controller on behalf of other users and ' +
        "take over the domain.$note $($read.ReadNote)`n`n$table")
    return $false
}
