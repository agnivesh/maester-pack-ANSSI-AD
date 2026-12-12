function Test-MtAnssiAdRodcRevealedPrivilegedAccount {
    <#
    .SYNOPSIS
    ANSSI-AD-052: No privileged account should be revealed on a read-only domain controller.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, is listed in the
    msDS-RevealedList attribute of a read-only domain controller (RODC): its secrets are cached
    there, and whoever takes over the RODC can take over the account. A domain without an RODC
    passes.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity. It reads msDS-RevealedList of the RODCs itself too.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the list may be incomplete or an RODC was not returned with its revealed accounts.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_priv_revealed.

    .EXAMPLE
    Test-MtAnssiAdRodcRevealedPrivilegedAccount

    Returns $true when no privileged account is revealed on an RODC, $false when one is, and
    $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdRodcRevealedPrivilegedAccount
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.052',
        Title = 'No privileged account should be revealed on a read-only domain controller',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdRodcRevealedPrivilegedAccount'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'DomainControllers')
    $read = Get-MtAnssiAdRodcList -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $rodcs = @($read.Rodc)
    if ($rodcs.Count -eq 0) {
        Add-MtTestResultDetail -Result 'The domain has no read-only domain controller.'
        return $true
    }
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $accounts = @($privileged.Account)
    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdRodc -Evidence $adState.ProtocolEvidence `
                -Attribute 'msDS-RevealedList')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
                -Subject 'The revealed accounts of the RODCs')
        return $null
    }

    $split = Select-MtAnssiAdRodcRevealedAccount -Controller $rodcs -Row $rows -Account $accounts
    $text = @{
        Scope  = 'read-only domain controllers'
        Unread = 'the read did not return them with msDS-RevealedList, which normally names ' +
        'the RODC itself and its krbtgt account, or with a value of an unknown form'
        Pass   = "None of the $($accounts.Count) privileged accounts is revealed on the " +
        "$($rodcs.Count) read-only domain controllers."
        Fail   = "$(@($split.Finding).Count) privileged accounts are revealed on read-only " +
        'domain controllers: their secrets are cached there, and whoever takes over the RODC ' +
        'can take over the account.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $rodcs.Count -Text $text -Column ([ordered]@{
            'Revealed on' = { $_.Rodc -join ', ' }
        })
}
