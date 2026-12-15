function Test-MtAnssiAdRodcRevealedPrivilegedAccount {
    <#
    .SYNOPSIS
    ANSSI-AD-052: No privileged account should be revealed on a read-only domain controller.

    .DESCRIPTION
    Fails when a privileged account, enabled or disabled, user or computer, is listed in the
    msDS-RevealedList attribute of a read-only domain controller (RODC): its secrets are cached
    there, and whoever takes over the RODC can take over the account. A domain in which neither
    Maester nor the pack's own search finds an RODC passes, unless the sites show a domain
    controller that may be one, or List Object mode is on and could hide one.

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
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.052.md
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
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'DomainControllers')
    $rootNote = Format-MtAnssiAdForestRootNote -Domain $adState.Domain
    $read = Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-RevealedList'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$rootNote$($read.Reason)")
        return $null
    }
    $rodcs = @($read.Rodc) + @($read.Unseen)
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $limit = 'An RODC that neither Maester nor the pack can read would go unnoticed.'
    if ($rodcs.Count -eq 0 -and -not $listObject.Gap) {
        $note = "$rootNote$($read.ReadNote) $($listObject.Note)".TrimEnd()
        Add-MtTestResultDetail -Result (
            "Maester and the pack's own search found no read-only domain controller. $limit $note")
        return $true
    }
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    if ($read.SourceNote) {
        $privileged.ReadNote = "$($read.SourceNote) $($privileged.ReadNote)"
    }
    $accounts = @($privileged.Account)
    $split = Select-MtAnssiAdRodcRevealedAccount -Controller $rodcs -Row $read.Row `
        -Account $accounts
    $text = @{
        Scope  = 'read-only domain controllers'
        Unread = 'the read did not return them with msDS-RevealedList, which normally names ' +
        'the RODC itself and its krbtgt account, or with a value of an unknown form'
        Pass   = "None of the $($accounts.Count) privileged accounts is revealed on the " +
        "$($rodcs.Count) read-only domain controllers. $limit"
        Fail   = "$(@($split.Finding).Count) privileged accounts are revealed on read-only " +
        'domain controllers: their secrets are cached there, and whoever takes over the RODC ' +
        'can take over the account.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding @($split.Finding) `
        -Unassessed $split.Unassessed -Total $rodcs.Count -Text $text -Column ([ordered]@{
            'Revealed on' = { $_.Rodc -join ', ' }
        })
}
