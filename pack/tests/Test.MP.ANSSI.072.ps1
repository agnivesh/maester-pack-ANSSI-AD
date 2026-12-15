function Test-MtAnssiAdGroupNestingLoop {
    <#
    .SYNOPSIS
    ANSSI-AD-072: Group nesting should not contain loops.

    .DESCRIPTION
    Fails when groups are, through nesting, members of each other (for example A in B and B in
    A), or when a group is a member of itself. Such loops do not grant extra rights in Active
    Directory, but they can confuse the tools used to review who belongs to which group.

    Maester does not collect the members of the groups, so the pack reads the name and the
    member and memberOf attributes of every group itself, in ranges to the end of long lists, on
    the domain controller and with the TLS mode of Maester's connection, as the identity running
    Maester; the result names that identity. An identity that cannot read the memberships of a
    group (the Group-Membership property set) sees it as empty, which can hide a loop.

    The test is skipped when the domain was not returned, the read fails or returns no group, or
    no loop is found but an object may be a group that was not judged or List Object mode is on.

    Corresponds to the ANSSI Active Directory checkpoint vuln_group_loop.

    .EXAMPLE
    Test-MtAnssiAdGroupNestingLoop

    Returns $true when group nesting has no loop, $false when it has one, and $null when the test
    is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.072.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.072',
        Title = 'Group nesting should not contain loops',
        Product = 'ad',
        Feature = 'groups',
        Area = 'access-control',
        ResourceType = 'Group',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdGroupNestingLoop'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                -Filter '(|(objectClass=group)(member=*))' `
                -Attribute 'name', 'objectClass', 'member', 'memberOf')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The members of the groups' -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity)
        return $null
    }
    $picked = Split-MtAnssiAdClassRow -Row $rows -Class 'group'
    $groups = $picked.Row
    $hiddenGap = Format-MtAnssiAdHiddenGroupGap -Row $rows -Picked $picked -State $adState
    if ($groups.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "${hiddenGap}Groups were not assessed: the pack, reading as " +
            "$($context.SafeIdentity), received none whose class is group. A domain always holds " +
            'built-in groups: the identity may lack read access.')
        return $null
    }
    $loops = @(Get-MtAnssiAdGroupLoop -Group $groups)
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = $hiddenGap + $listObject.Gap
    $readNote = Format-MtAnssiAdReadNote -Context $context -Subject "The $($groups.Count) groups"
    $note = "$($gap.Trim()) $(Get-MtAnssiAdListContentsLimit) $readNote $($listObject.Note)".Trim()
    Write-Verbose "Groups: $($groups.Count), nesting loops: $($loops.Count)"
    if ($loops.Count -eq 0) {
        return Write-MtAnssiAdNoFindingVerdict -Gap $gap -Text (
            "Group nesting has no loop among the $($groups.Count) groups. An identity that " +
            'cannot read the memberships of a group sees it as empty, which can hide a loop. A ' +
            "group that hides its class and its memberships can be missed. $note")
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $loops -Column ([ordered]@{
            'Groups in the loop' = { @($_.Group | ForEach-Object { $_.Name }) -join ', ' }
            'Size'               = { @($_.Group).Count }
        })
    Add-MtTestResultDetail -Result (
        "Group nesting has $($loops.Count) loops: the groups of each loop are, through nesting, " +
        "members of each other. $note`n`n$table")
    return $false
}
