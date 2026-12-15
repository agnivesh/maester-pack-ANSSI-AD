function Test-MtAnssiAdPrivilegedAdminCount {
    <#
    .SYNOPSIS
    ANSSI-AD-051: Members of privileged groups should have adminCount set to 1.

    .DESCRIPTION
    Fails when an account, enabled or disabled, user or computer, that is a member, direct or
    nested, of a privileged group has an adminCount other than 1. Every privileged group of
    ANSSI is protected by AdminSDHolder, and Active Directory sets adminCount to 1 on its
    members. Another value may have been changed by someone, possibly to hide the account from
    tools that look for it. An account returned without adminCount is reported as 'not set' when
    the same read returned adminCount for another member: the identity can then read it. An
    unset value can also mean that SDProp has not reached the account yet, or that dSHeuristics
    excludes the group from the protection; the result says so. When the read returned adminCount
    for no account, those without it are not assessed. Accounts privileged only through their
    primary group are not evaluated.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity. It reads adminCount of the accounts itself too.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete, the read did not return an account, or it returned none with
    adminCount.

    Corresponds to the ANSSI Active Directory checkpoint vuln_privileged_members_no_admincount.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedAdminCount

    Returns $true when every member has adminCount 1, $false when one does not, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.051.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.051',
        Title = 'Members of privileged groups should have adminCount set to 1',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1098',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedAdminCount'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @(Get-MtAnssiAdProtectedGroupMember -Privileged $privileged)
    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdapByDn -Evidence $adState.ProtocolEvidence `
                -Attribute 'adminCount' `
                -DistinguishedName @($accounts | ForEach-Object { [string]$_.DistinguishedName }))
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
                -Subject 'The adminCount values of the privileged accounts')
        return $null
    }

    $split = Select-MtAnssiAdAdminCountGap -Account $accounts -Row $rows
    $cause = Format-MtAnssiAdAdminCountCause -Split $split
    $text = @{
        Scope  = 'members of privileged groups'
        Unread = 'the read did not return them, or returned them without adminCount while it ' +
        'returned it for no other account, so it may be unreadable ' +
        "($(Format-MtAnssiAdAccountList -Account $split.Unassessed))"
        Pass   = "All $($accounts.Count) members of privileged groups have adminCount 1."
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) members of " +
        "privileged groups have an adminCount that is not 1.$cause"
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed @($split.Unassessed).Count -Total $accounts.Count -Text $text `
        -Column ([ordered]@{ 'adminCount' = { $_.AdminCount } })
}
