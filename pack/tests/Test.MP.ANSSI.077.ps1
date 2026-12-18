function Test-MtAnssiAdPrivilegedForeignMember {
    <#
    .SYNOPSIS
    ANSSI-AD-077: Privileged groups should not have members from outside the forest.

    .DESCRIPTION
    Fails when a privileged group, or a group nested in one, has a member from outside the forest:
    an object whose domain SID (S-1-5-21) is not that of a domain of the forest. A member of
    another domain of the same forest is not one. The origin is decided by SID, read with the
    extended names of the member attribute, and by the SIDs of the cross-references of the
    domains of the forest, never by a name. Such a member is not protected by adminSDHolder, and
    its security cannot be assessed from this forest.

    A member whose SID was not read, is not a domain SID, or cannot be placed because the domains
    of the forest were not read, cannot be assessed: the test is skipped unless a foreign member
    is found, and it is skipped when the list of members may be incomplete.

    ANSSI lists this point as a warning, not as a vulnerability.

    Corresponds to the ANSSI Active Directory warning warning_privileged_members_foreign.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedForeignMember

    Returns $true when no privileged group has a member from outside the forest, $false when one
    has, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.077.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.077',
        Title = 'Privileged groups should not have members from outside the forest',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedForeignMember'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration', 'Trusts')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $outside = Get-MtAnssiAdOutsideMember -Privileged $privileged -State $adState
    $member = @($outside.Member)
    $foreign = @($member | Where-Object { $_.Origin -eq 'Foreign' })
    $inForest = @($member | Where-Object { $_.Origin -eq 'Forest' })
    $doubt = Get-MtAnssiAdMemberListDoubt -Privileged $privileged `
        -Placed @($member | Where-Object { $_.Origin -ne 'Domain' } |
            ForEach-Object { $_.DistinguishedName })
    if ($outside.Failure) {
        $doubt = "The SIDs of the members of other domains could not be read " +
            "($(Get-MtSafeMarkdown $outside.Failure)). $doubt".Trim()
    }
    $text = @{
        Unread = 'member(s) of the privileged groups could not be placed in or outside the forest'
        Pass   = 'No member of a privileged group comes from outside the forest, ' +
        "$($inForest.Count) member(s) from other domains of the forest not counted."
        Fail   = "$($foreign.Count) member(s) of the privileged groups come from outside the " +
        'forest. They are not protected by adminSDHolder, and their security cannot be ' +
        'assessed here: check it in their own forest.'
    }
    return Write-MtAnssiAdMemberVerdict -Privileged $privileged -Finding $foreign `
        -Unassessed @($member | Where-Object { $_.Origin -eq 'Unknown' }) -Doubt $doubt `
        -Text $text -Column ([ordered]@{
            'Member' = { $_.DistinguishedName }
            'SID'    = { $_.Sid }
            'Group'  = { $_.Group -join ', ' }
        })
}
