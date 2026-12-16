function Test-MtAnssiAdPrivilegedKerberosPreauthDisabled {
    <#
    .SYNOPSIS
    ANSSI-AD-018: Privileged accounts should require Kerberos preauthentication.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, has the
    DONT_REQ_PREAUTH flag (0x400000) in userAccountControl. Anyone can then ask for a ticket
    encrypted with a key derived from its password and try to crack it offline (AS-REP
    roasting).

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or the flags of an account were not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_preauth_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedKerberosPreauthDisabled

    Returns $true when every privileged account requires Kerberos preauthentication, $false
    when one does not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.018.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.018',
        Title = 'Privileged accounts should require Kerberos preauthentication',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558.004',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedKerberosPreauthDisabled'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account)
    $split = Select-MtAnssiAdAccountFlag -Account $accounts -Flag 0x400000
    $text = @{
        Scope  = 'privileged accounts'
        Unread = 'their userAccountControl was not read'
        Pass   = "None of the $($accounts.Count) privileged accounts has Kerberos " +
        'preauthentication disabled.'
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged accounts have " +
        'Kerberos preauthentication disabled (DONT_REQ_PREAUTH). Anyone can ask for a ticket ' +
        'encrypted with a key derived from their password and try to crack it offline.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Password last set' = { Format-MtAnssiAdDate $_.Item.PasswordLastSet }
            'Last logon'        = { Format-MtAnssiAdDate $_.Item.LastLogonDate -NullText 'Unknown' }
        })
}
