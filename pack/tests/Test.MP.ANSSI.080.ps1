function Test-MtAnssiAdPrivilegedLogonScript {
    <#
    .SYNOPSIS
    ANSSI-AD-080: Privileged accounts should not have a logon script.

    .DESCRIPTION
    Fails when a privileged user account, enabled or disabled, has a scriptPath, the logon script
    that Windows runs each time the user signs in. A privileged account is a member, direct,
    nested or through its primary group, of a privileged group of ANSSI
    (Get-MtAnssiAdPrivilegedAccount). Computer accounts are not judged: the script runs at the
    sign-in of a user.

    A scriptPath that is empty cannot be told from one the identity cannot read, so the result
    says so. A user whose scriptPath was not returned at all cannot be assessed: the test is
    skipped unless another account has a logon script, and when the list of privileged accounts
    may be incomplete.

    ANSSI lists this point as a warning, not as a vulnerability.

    Corresponds to the ANSSI Active Directory warning warning_logonscript_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedLogonScript

    Returns $true when no privileged user has a logon script, $false when one does, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.080.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.080',
        Title = 'Privileged accounts should not have a logon script',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1037.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedLogonScript'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $users = @($privileged.Account | Where-Object { $_.Kind -eq 'User' })
    $unassessed = @($users | Where-Object { $null -eq $_.Item.ScriptPath })
    $finding = @($users | Where-Object { "$($_.Item.ScriptPath)".Trim() })
    $text = @{
        Scope  = 'privileged user accounts'
        Unread = 'their scriptPath was not returned'
        Pass   = "None of the $($users.Count) privileged user accounts has a logon script. " +
        'An empty scriptPath cannot be told from a scriptPath the identity cannot read; ' +
        'computer accounts are not judged.'
        Fail   = "$($finding.Count) of $($users.Count) privileged user accounts have a logon " +
        'script (scriptPath). Whoever can change that script or its share runs code as the ' +
        'privileged account at its next sign-in. Use a GPO instead.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding $finding `
        -Unassessed $unassessed.Count -Total $users.Count -Text $text -Column ([ordered]@{
            'Logon script' = { $_.Item.ScriptPath }
        })
}
