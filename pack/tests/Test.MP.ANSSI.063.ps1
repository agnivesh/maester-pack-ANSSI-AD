function Test-MtAnssiAdPrivilegedReversiblePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-063: Privileged accounts should not store passwords with reversible encryption.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, has the
    ENCRYPTED_TEXT_PWD_ALLOWED flag (0x80) in userAccountControl. Its password is then stored in
    a form that anyone with administrator rights on a domain controller can turn back into
    clear text.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the flags of an account were not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_reversible_password_priv_uac.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedReversiblePassword

    Returns $true when no privileged account stores its password with reversible encryption,
    $false when one does, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.063.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.063',
        Title = 'Privileged accounts should not store passwords with reversible encryption',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1003.006',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedReversiblePassword'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account)
    $split = Select-MtAnssiAdAccountFlag -Account $accounts -Flag 0x80
    $text = @{
        Scope  = 'privileged accounts'
        Unread = 'their userAccountControl was not read'
        Pass   = "None of the $($accounts.Count) privileged accounts stores its password " +
        'with reversible encryption.'
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged accounts store " +
        'their password with reversible encryption (ENCRYPTED_TEXT_PWD_ALLOWED). Anyone with ' +
        'administrator rights on a domain controller can read it in clear text.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Password last set' = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
        })
}
