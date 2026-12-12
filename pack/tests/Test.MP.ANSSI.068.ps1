function Test-MtAnssiAdRodcDeniedGroupMember {
    <#
    .SYNOPSIS
    ANSSI-AD-068: The Denied RODC Password Replication Group should keep its default members.

    .DESCRIPTION
    Fails when the Denied RODC Password Replication Group (the domain SID followed by 572) lacks
    one of the direct members ANSSI requires: Domain Controllers (516), Read-only Domain
    Controllers (521), Group Policy Creator Owners (520), Domain Admins (512), Cert Publishers
    (517), the krbtgt account (502), Schema Admins (518) and Enterprise Admins (519). Every
    read-only domain controller (RODC) refuses to cache the passwords of this group's members,
    so a missing member loses that protection.

    Maester does not collect group members, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The group is found by its SID, and each member is judged by
    the SID the directory holds for it. Schema Admins and Enterprise Admins exist only in the
    forest root domain; in another domain they are not checked, and the result says so.

    The test is skipped when the domain, its SID or the forest root was not read, when the group
    cannot be read or is not found, and when the default members that seem missing could be among
    the members that could not be read (no SID, or not listed by the group to the identity). A
    group that shows no member fails when the built-in Users group shows one to the same identity.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_denied_group.

    .EXAMPLE
    Test-MtAnssiAdRodcDeniedGroupMember

    Returns $true when the group holds all its default members, $false when one is missing, and
    $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdRodcDeniedGroupMember
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.068',
        Title = 'The Denied RODC Password Replication Group should keep its default members',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdRodcDeniedGroupMember'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $scope = Get-MtAnssiAdDeniedGroupScope -State $adState
    if ($scope.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $scope.Reason
        return $null
    }
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid "$($scope.DomainSid)-572" `
        -Name 'the Denied RODC Password Replication Group (RID 572)' -VerifyEmpty
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $missing = @(Get-MtAnssiAdDeniedGroupGap -MemberSid @($read.Group.Member.Sid) `
            -DomainSid $scope.DomainSid -IsForestRoot:$scope.IsForestRoot)
    $note = "$($scope.Note)$($read.Note)"
    Write-Verbose "Missing default members: $($missing.Count), unread: $($read.Unread.Count)"

    if ($missing.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The Denied RODC Password Replication Group holds all the default members. $note")
        return $true
    }
    $names = Get-MtSafeMarkdown (@($missing.Name) -join ', ')
    if ($missing.Count -le $read.Unread.Count -or $read.Group.HiddenCount -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "These default members were not found among the members read: $names. They may be " +
            "among the members that could not be read. $note")
        return $null
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $missing -Column ([ordered]@{
            'Default member not found' = { $_.Name }
            'SID'                      = { $_.Sid }
        })
    $gap = "$($missing.Count) default members."
    if ($read.Unread.Count -gt 0) {
        $gap = "default members, at least $($missing.Count - $read.Unread.Count); the members " +
        'listed may include members whose SID could not be read.'
    }
    Add-MtTestResultDetail -Result (
        "The Denied RODC Password Replication Group is missing $gap Read-only domain " +
        "controllers may cache their passwords. $note`n`n$table")
    return $false
}
