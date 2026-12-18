function Test-MtAnssiAdAdminCountAccount {
    <#
    .SYNOPSIS
    ANSSI-AD-081: Accounts outside the protected groups should not have adminCount set.

    .DESCRIPTION
    Reports two kinds of account, user or computer. ANSSI grade 1: an enabled account with
    adminCount 1 that is in no group protected by AdminSDHolder; Active Directory sets adminCount
    to 1 on a member of a protected group and does not clear it when the account leaves. ANSSI
    grade 3: every account with adminCount 0, which means that someone accepted the risk or reset
    the value without a record.

    An account is in a protected group when it is among the privileged accounts of ANSSI
    (Get-MtAnssiAdPrivilegedAccount), or in Replicator or Read-only Domain Controllers (members
    or primary group), which AdminSDHolder protects too. The krbtgt account is protected without a
    group and is left out. The pack reads the accounts with an adminCount itself, as the
    identity running Maester; the result names that identity.

    ANSSI lists this point as a warning, not as a vulnerability. The test is skipped when the
    privileged accounts cannot be listed, the read fails, or it finds nothing but a doubt
    remains (Get-MtAnssiAdAdminCountDoubt).

    Corresponds to the ANSSI Active Directory warning warning_admincount.

    .EXAMPLE
    Test-MtAnssiAdAdminCountAccount

    Returns $true when no account is reported, $false when one is, $null when skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.081.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.081',
        Title = 'Accounts outside the protected groups should not have adminCount set',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    $read = Read-MtAnssiAdAdminCountRow -Evidence $adState.ProtocolEvidence `
        -SafeIdentity $context.SafeIdentity
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $other = Read-MtAnssiAdOtherProtectedMember -Evidence $adState.ProtocolEvidence `
        -Privileged $privileged -SafeIdentity $context.SafeIdentity
    $split = Select-MtAnssiAdAdminCountAccount -Row $read.Row -Privileged $privileged `
        -Cleared $other.Member -ClearedUnread $other.Unread
    $findings = @($split.Finding)
    $tail = Format-MtAnssiAdAdminCountNote -Split $split -Other $other -Privileged $privileged `
        -Context $context -HasOne $read.HasOne

    if ($findings.Count -eq 0) {
        $doubt = Get-MtAnssiAdAdminCountDoubt -Split $split -HasOne $read.HasOne `
            -Privileged $privileged
        if ($doubt) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
            return $null
        }
        Add-MtTestResultDetail -Result ('No account has adminCount 0, and every enabled ' +
            "account with adminCount 1 is in a protected group. $tail")
        return $true
    }

    $levelOne = @($findings | Where-Object -Property Level -EQ -Value 1).Count
    Add-MtTestResultDetail -Result ("Found $($findings.Count) account(s), $levelOne of them " +
        'with adminCount 1 that are in no privileged group, the others with adminCount 0. An ' +
        'account with adminCount 1 has had the rights of a protected group and keeps its ' +
        'inheritance disabled; an adminCount of 0 can hide that. ANSSI lists this as a warning, ' +
        "not as a vulnerability. $tail`n`n" + (Format-MtAnssiAdAdminCountTable -Finding $findings))
    return $false
}
