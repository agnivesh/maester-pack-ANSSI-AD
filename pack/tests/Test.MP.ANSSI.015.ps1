function Test-MtAnssiAdPrivilegedNeverExpiringPassword {
    <#
    .SYNOPSIS
    ANSSI-AD-015: Privileged accounts should not have passwords that never expire.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, has the
    DONT_EXPIRE_PASSWORD flag (0x10000) in userAccountControl. Without a periodic rotation, an
    attacker who takes over the account keeps its rights for as long as the password stays.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the flags of an account were not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dont_expire_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedNeverExpiringPassword

    Returns $true when no privileged account has a password that never expires, $false when one
    has, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.015.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.015',
        Title = 'Privileged accounts should not have passwords that never expire',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedNeverExpiringPassword'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account)
    $split = Select-MtAnssiAdAccountFlag -Account $accounts -Flag 0x10000
    $text = @{
        Scope  = 'privileged accounts'
        Unread = 'their userAccountControl was not read'
        Pass   = "None of the $($accounts.Count) privileged accounts has a password that never " +
        'expires.'
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged accounts have a " +
        'password that never expires (DONT_EXPIRE_PASSWORD). An attacker who takes over one ' +
        'keeps its rights for as long as the password is not changed.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Password last set' = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.Item.LastLogonDate -NullText 'Unknown' }
        })
}
