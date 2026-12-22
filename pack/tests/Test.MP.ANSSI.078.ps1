function Test-MtAnssiAdPrivilegedForestMemberUnprotected {
    <#
    .SYNOPSIS
    ANSSI-AD-078: Cross-domain members of privileged groups should be protected in their home
    domain.

    .DESCRIPTION
    The adminSDHolder mechanism protects only the members of a protected group that belong to the
    domain of the group. A member from another domain of the forest is protected only when it is
    in a protected group of its own domain. This test finds the members of the privileged groups,
    and of the groups nested in them, whose SID is that of another domain of the forest, decided
    by SID (Get-MtAnssiAdOutsideMember). It cannot read the protected groups of that other domain
    from this one, so it cannot judge those members: it is skipped and names them. It passes
    when the privileged groups have no such member. The Enterprise Admins group of the forest root
    in the Administrators group of a child domain is a default and is left out.

    A member whose origin cannot be settled prevents a pass too, and the test is skipped when the
    list of members may be incomplete.

    ANSSI lists this point as a warning, not as a vulnerability.

    Corresponds to the ANSSI Active Directory warning
    warning_privileged_members_no_adminsdholder.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedForestMemberUnprotected

    Returns $true when no privileged group has a member from another domain of the forest, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.078.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.078',
        Title = 'Cross-domain members of privileged groups should be protected in their home domain',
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

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedForestMemberUnprotected'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration', 'Trusts')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $outside = Get-MtAnssiAdOutsideMember -Privileged $privileged -State $adState
    $member = @($outside.Member)
    $judged = @($member | Where-Object {
            ($_.Origin -eq 'Forest' -and -not $_.Default) -or $_.Origin -eq 'Unknown' })
    $doubt = Get-MtAnssiAdMemberListDoubt -Privileged $privileged `
        -Placed @($member | Where-Object { $_.Origin -ne 'Domain' } |
            ForEach-Object { $_.DistinguishedName })
    if ($outside.Failure) {
        $doubt = "The SIDs of the members of other domains could not be read " +
            "($(Get-MtSafeMarkdown $outside.Failure)). $doubt".Trim()
    }
    $text = @{
        Unread = 'member(s) of the privileged groups come from another domain of the forest or ' +
        'from an unknown origin, and were not judged: the protected groups of their own ' +
        'domain cannot be read from this domain'
        Skip   = 'Whether these members are in a protected group of their own domain is not ' +
        'assessed.'
        Pass   = 'No member of a privileged group belongs to another domain of the forest.'
        Fail   = ''
    }
    return Write-MtAnssiAdMemberVerdict -Privileged $privileged -Finding @() -Unassessed $judged `
        -Doubt $doubt -Text $text -Column ([ordered]@{})
}
