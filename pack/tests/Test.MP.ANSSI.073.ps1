function Test-MtAnssiAdPrivilegedAuthenticationSilo {
    <#
    .SYNOPSIS
    ANSSI-AD-073: Privileged accounts should be in an enforced authentication policy silo.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, is not a member of
    an authentication policy silo, is assigned to no silo or to another one than the one that
    lists it, or is in a silo that is not enforced. ANSSI asks that every privileged account be a
    member of a properly configured silo and assigned to it (msDS-AssignedAuthNPolicySilo).

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity. It reads the silos and the assigned silo of each account itself
    too.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or a value it needs was not returned.

    Corresponds to the ANSSI Active Directory checkpoint vuln_silo_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedAuthenticationSilo

    Returns $true when every privileged account is in an enforced silo and assigned to it,
    $false when one is not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.073.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.073',
        Title = 'Privileged accounts should be in an enforced authentication policy silo',
        Product = 'ad',
        Feature = 'authentication-policies',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Low',
        UserImpact = 'High',
        ImplementationCost = 'High',
        Mitre = 'T1550',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedAuthenticationSilo'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account)
    $read = Read-MtAnssiAdSiloData -State $adState -Account $accounts
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $split = Select-MtAnssiAdSiloGap -Account $accounts -Silo $read.Silo -Row $read.Row
    $inferred = ''
    if ($split.Inferred -gt 0) {
        $inferred = " $($split.Inferred) of them were returned without " +
        'msDS-AssignedAuthNPolicySilo, taken as unset because the same read returned it for ' +
        'other accounts.'
    }
    $dflNote = Get-MtAnssiAdDfl2012R2Note -State $adState -Feature 'Authentication Policy Silo'
    $dflSuffix = if ($dflNote) { " $dflNote" } else { '' }
    $text = @{
        Scope  = 'privileged accounts'
        Unread = 'their assigned silo, or the enforcement or members of a silo, was not returned'
        Skip   = (Format-MtAnssiAdHiddenClassGap -Count $read.HiddenCount `
                -Kind 'authentication policy silos').Trim()
        Pass   = "All $($accounts.Count) privileged accounts are assigned to an enforced " +
        "authentication policy silo that lists them.$dflSuffix"
        Fail   = "$(@($split.Finding).Count) of $($accounts.Count) privileged accounts are not " +
        'in an enforced authentication policy silo they are assigned to. The pack sees ' +
        "$(@($read.Silo).Count - $read.HiddenCount) silos in the forest.$inferred$dflSuffix"
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $accounts.Count -Text $text -Column ([ordered]@{
            'Silo gap' = { $_.Gap }
        })
}
