function Test-MtAnssiAdPrivilegedStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-021: Privileged accounts should change their password at least every 3 years.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, has not changed its
    password for more than 3 years. The built-in Administrator account (RID 500) is checked too,
    as ANSSI asks, even when it is not in a privileged group.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the password date of an account was not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_password_change_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedStalePassword

    Returns $true when every privileged password changed in the last 3 years, $false when one
    did not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.021.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.021',
        Title = 'Privileged accounts should change their password at least every 3 years',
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

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedStalePassword'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @(Add-MtAnssiAdBuiltInAdministrator -Privileged $privileged)
    $split = Select-MtAnssiAdStalePassword -Account $accounts `
        -Before ([datetime]::UtcNow.AddYears(-3))
    $text = @{
        Scope  = 'privileged accounts'
        Unread = 'their password date was not read, or their password must be changed at ' +
        'next logon'
        Pass   = "All $($accounts.Count) privileged accounts changed their password in the " +
        'last 3 years.'
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged accounts have not " +
        'changed their password for more than 3 years. A password that stays the same gives an ' +
        'attacker who got it a lasting access.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Password last set' = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
        })
}
