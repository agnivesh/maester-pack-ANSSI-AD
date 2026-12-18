function Test-MtAnssiAdAdminCountAccount {
    <#
    .SYNOPSIS
    ANSSI-AD-081: Accounts outside the protected groups should not have adminCount set.

    .DESCRIPTION
    Reports two kinds of account, user or computer. ANSSI grade 1: an enabled account with
    adminCount 1 that is in no group protected by AdminSDHolder. Active Directory sets adminCount
    to 1 on a member of a protected group and does not clear it when the account leaves: the
    account keeps its inheritance disabled and may keep the rights it had. ANSSI grade 3: every
    account with adminCount 0, which means that someone accepted the risk or reset the value
    without a record.

    An account is in a protected group when it is among the privileged accounts of ANSSI
    (Get-MtAnssiAdPrivilegedAccount), or in Replicator or Read-only Domain Controllers, which
    AdminSDHolder protects too. The krbtgt accounts are protected without a group and are left
    out. The pack reads the accounts with an adminCount itself, as the identity running Maester;
    the result names that identity.

    ANSSI lists this point as a warning, not as a vulnerability. The test is skipped when the
    privileged accounts cannot be listed, when the read fails or returns no adminCount, or when it
    finds nothing but an account could not be assessed. A doubt about the list of privileged
    accounts is never a finding.

    Corresponds to the ANSSI Active Directory warning warning_admincount.

    .EXAMPLE
    Test-MtAnssiAdAdminCountAccount

    Returns $true when no account is reported, $false when one is, and $null when the test is
    skipped.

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

    Write-Verbose 'Starting Test-MtAnssiAdAdminCountAccount'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                -Filter '(&(objectClass=user)(adminCount=*))' `
                -Attribute @('adminCount', 'userAccountControl', 'sAMAccountName', 'objectClass'))
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
                -Subject 'The adminCount values of the accounts')
        return $null
    }
    $withOne = @($rows | Where-Object { @($_.Attribute['adminCount'])[0] -eq '1' })
    if ($withOne.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The search returned no account with adminCount 1, read as ' +
            "$($context.SafeIdentity). Administrator and krbtgt always have it, so the identity " +
            'probably cannot read adminCount, and the accounts cannot be assessed.')
        return $null
    }

    $other = Read-MtAnssiAdOtherProtectedMember -Evidence $adState.ProtocolEvidence `
        -Privileged $privileged -SafeIdentity $context.SafeIdentity
    $split = Select-MtAnssiAdAdminCountAccount -Row $rows -Privileged $privileged `
        -Cleared $other.Member -ClearedUnread $other.Unread
    $findings = @($split.Finding)
    $levelOne = @($findings | Where-Object -Property Level -EQ -Value 1)
    $levelThree = @($findings | Where-Object -Property Level -EQ -Value 3)

    $notes = [System.Collections.Generic.List[string]]::new()
    if ($split.Unassessed -gt 0) {
        $notes.Add("$($split.Unassessed) account(s) could not be assessed: the list of " +
            'privileged accounts may be incomplete, Replicator and Read-only Domain Controllers ' +
            'could not be read, their userAccountControl was not returned, or their adminCount ' +
            'is not 0 or 1.')
    }
    if ($other.Reason) { $notes.Add($other.Reason) }
    $unresolved = Format-MtAnssiAdUnresolvedNote -Privileged $privileged
    if ($unresolved) { $notes.Add($unresolved) }
    $notes.Add("$($privileged.ReadNote) $($privileged.SearchNote)".Trim())
    $notes.Add("The adminCount values were read by the pack as $($context.SafeIdentity)." +
        $context.CredentialNote)
    $tail = $notes -join ' '

    if ($findings.Count -eq 0) {
        if ($split.Unassessed -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
            return $null
        }
        Add-MtTestResultDetail -Result ('No account has adminCount 0, and every enabled account ' +
            "with adminCount 1 is in a protected group. $tail")
        return $true
    }

    $found = [System.Collections.Generic.List[string]]::new()
    if ($levelOne.Count -gt 0) {
        $found.Add("$($levelOne.Count) account(s) with adminCount 1 that are in no " +
            'privileged group')
    }
    if ($levelThree.Count -gt 0) {
        $found.Add("$($levelThree.Count) account(s) with adminCount 0")
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Level, Name) -Column ([ordered]@{
            'Type'        = { $_.Type }
            'Account'     = { $_.Name }
            'Enabled'     = { $_.Enabled }
            'adminCount'  = { $_.AdminCount }
            'ANSSI grade' = { $_.Level }
        })
    Add-MtTestResultDetail -Result ("Found $($found -join ' and '). An account with adminCount 1 " +
        'has had the rights of a protected group and keeps its inheritance disabled; an ' +
        'adminCount of 0 can hide that. ANSSI lists this as a warning, not as a ' +
        "vulnerability. $tail`n`n$table")
    return $false
}
