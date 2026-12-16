function Test-MtAnssiAdPrivilegedProtectedUserMembership {
    <#
    .SYNOPSIS
    ANSSI-AD-062: Privileged user accounts should be members of Protected Users.

    .DESCRIPTION
    Fails when a privileged user account, enabled or disabled, is not a member, directly,
    through nested groups or through its primary group, of the Protected Users group of the
    domain (RID 525). When the domain has no such group, every privileged user account is
    reported. Computer accounts are not evaluated.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or a member of Protected Users could not be followed.

    Corresponds to the ANSSI Active Directory checkpoint vuln_protected_users.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedProtectedUserMembership

    Returns $true when every privileged user account is a member of Protected Users, $false
    when one is not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.062.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.062',
        Title = 'Privileged user accounts should be members of Protected Users',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'High',
        ImplementationCost = 'Medium',
        Mitre = 'T1003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedProtectedUserMembership'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account | Where-Object { $_.Kind -eq 'User' })
    $split = Select-MtAnssiAdProtectedUserGap -Privileged $privileged -Account $accounts
    $dflNote = Get-MtAnssiAdDfl2012R2Note -State $adState -Feature 'Protected Users'
    $dflSuffix = if ($dflNote) { " $dflNote" } else { '' }
    $failBenefit = if ($dflNote) {
        'which keeps their credentials off supported computers (client-side), while ' +
        'domain-controller-side protections (Kerberos with AES, shorter tickets and blocked ' +
        'delegation) require Windows Server 2012 R2 functional level.'
    } else {
        'which would enforce Kerberos with AES, shorten their tickets, keep their credentials ' +
        'off the computers they use and block delegation.'
    }
    $text = @{
        Scope  = 'privileged user accounts'
        Unread = 'a member of Protected Users could not be followed, the group hides members ' +
        '(memberOf shows one it does not list), the type of a group nested ' +
        'in it was not read, or it may be one of the groups returned without their SID'
        Pass   = "All $($accounts.Count) privileged user accounts are members of Protected " +
        "Users.$dflSuffix"
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged user accounts are " +
        "not members of Protected Users, $failBenefit$($split.Doubt)$dflSuffix"
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text
}
