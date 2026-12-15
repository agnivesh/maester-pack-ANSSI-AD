function Test-MtAnssiAdPrivilegedPasswordPolicy {
    <#
    .SYNOPSIS
    ANSSI-AD-050: Privileged user accounts should have a strong password policy.

    .DESCRIPTION
    Fails when the password policy that applies to a privileged user account, enabled or
    disabled, allows passwords shorter than 8 characters, passwords that never expire, or
    passwords unchanged for more than 3 years. The policy is the resultant fine-grained password
    policy (PSO) of the account (msDS-ResultantPSO), or the domain password policy when it has
    none. Computer accounts are not evaluated: password policies do not apply to them.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity. It reads msDS-ResultantPSO of the accounts itself too.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the policy of an account could not be found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_privileged_members_password.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedPasswordPolicy

    Returns $true when every privileged user account has a strong password policy, $false
    when one does not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.050.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.050',
        Title = 'Privileged user accounts should have a strong password policy',
        Product = 'ad',
        Feature = 'password-policy',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1110',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedPasswordPolicy'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'FineGrainedPasswordPolicies')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    $reason = $privileged.Reason
    if (-not $reason) {
        $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'FineGrainedPasswordPolicies'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $accounts = @($privileged.Account | Where-Object { $_.Kind -eq 'User' })
    $read = Read-MtAnssiAdResultantPolicy -State $adState -Account $accounts
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $split = Get-MtAnssiAdPrivilegedPasswordPolicy -Account $accounts -Row $read.Row `
        -Pso $adState.FineGrainedPasswordPolicies -Domain $adState.Domain `
        -PsoReadable $read.PsoReadable
    $byDomain = ''
    if ($split.ByDomain -gt 0) {
        $byDomain = " $($split.ByDomain) of them have no resultant PSO and were judged by the " +
        'domain password policy; an msDS-ResultantPSO the identity cannot read looks the same.'
    }
    $text = @{
        Scope  = 'privileged user accounts'
        Unread = 'the read did not return them, their fine-grained password policy (PSO) is ' +
        'not among those Maester read, the values of their policy were not read, or they have ' +
        'no resultant PSO and the identity cannot read the PSOs, which may hide one'
        Pass   = "All $($accounts.Count) privileged user accounts have a password policy with a " +
        'minimum length of 8 or more and a maximum age of 3 years or less.' + $byDomain
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged user accounts have " +
        'a weak password policy: passwords shorter than 8 characters, or that may stay ' +
        'unchanged for more than 3 years.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Policy'   = { $_.Policy }
            'Weakness' = { $_.Weakness -join '; ' }
        })
}
