function Test-MtAnssiAdDelegationToPrivilegedService {
    <#
    .SYNOPSIS
    ANSSI-AD-008: No account should have constrained delegation to a privileged service.

    .DESCRIPTION
    Fails when a user or computer account has constrained delegation to a privileged service, in
    its msDS-AllowedToDelegateTo attribute. Such an account can obtain tickets to that service on
    behalf of other users, which leads to the compromise of the domain. Disabled accounts
    and accounts that also have protocol transition are reported too; ANSSI-AD-010 reports the
    latter on their own.

    A service is privileged here when it runs on a domain controller of the domain, is the krbtgt
    service, or belongs to a privileged account: a member, direct, nested or through its primary
    group, of a privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The test is skipped
    when it finds nothing but an account delegates to another service and the list of privileged
    accounts is missing or may be incomplete.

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
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.008.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.008',
        Title = 'No account should have constrained delegation to a privileged service',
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

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'DomainControllers')
    $read = Get-MtAnssiAdDcDelegation -State $adState `
        -Privileged (Get-MtAnssiAdPrivilegedAccount -State $adState)
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gapText = (@($read.UnreadText, $read.ForeignGap, $listObject.Gap |
            Where-Object { $_ } | Where-Object { -not $read.ReadNote.Contains($_) })) -join ' '
    $readNote = ((@($read.ReadNote) + @($listObject.Note |
            Where-Object { $_ } |
            Where-Object { -not $read.ReadNote.Contains($_) })) -join ' ').Trim()

    $findings = @($read.Account)
    Write-Verbose "Accounts with constrained delegation to a privileged service: $($findings.Count)"
    if ($findings.Count -eq 0 -and ($read.TargetGap -or $gapText)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$gapText $readNote".Trim())
        return $null
    }
    if ($findings.Count -eq 0) {
        $verdict = 'No accounts have constrained delegation to a domain controller, krbtgt, ' +
        'or a privileged service.'
        $pass = (@($verdict, $readNote) | Where-Object { $_ }) -join ' '
        Add-MtTestResultDetail -Result $pass
        return $true
    }

    $table = Format-MtAnssiAdDelegationTable -Account $findings
    $summary = "**$($findings.Count) account(s) found** with constrained delegation to a " +
    'domain controller, krbtgt, or a privileged service. An attacker who compromises these ' +
    'accounts can impersonate users to those targets and take over the domain.'
    $footer = (@($gapText, $readNote) | Where-Object { $_ }) -join ' '
    $body = (@($summary, $table, $footer) | Where-Object { $_ }) -join "`n`n"
    Add-MtTestResultDetail -Result $body
    return $false
}
