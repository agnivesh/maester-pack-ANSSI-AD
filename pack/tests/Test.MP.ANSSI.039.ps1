function Test-MtAnssiAdPreWindows2000AnonymousAccess {
    <#
    .SYNOPSIS
    ANSSI-AD-039: The Pre-Windows 2000 Compatible Access group should not include Anonymous Logon.

    .DESCRIPTION
    Fails when the built-in group Pre-Windows 2000 Compatible Access (S-1-5-32-554) has the
    Anonymous Logon identity (S-1-5-7) as a direct or nested member. This membership allows
    anonymous access to some of the content of Active Directory on the domain controllers.

    Maester does not collect group members, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The group is found by its SID, since its name is translated
    in localized installations, and each member by the SID the directory holds for it.

    Other members are reported by ANSSI-AD-056. The test is skipped when the group cannot be
    read or is not found, and when no Anonymous Logon member was found but a member of the domain
    was read without its SID, or the group does not list every member to the identity. The same
    applies below the root: a nested group that could not be read, shows no member, or has no
    readable groupType (so it is not proven to be a security group, whose members alone gain
    access through it) leaves the nested read incomplete, unless Anonymous Logon was found
    anyway. A group
    that shows no member passes when the built-in Users group lists its members to the same
    identity, which shows that it can read group membership; otherwise the test is skipped.

    Corresponds to the ANSSI Active Directory checkpoint vuln_compatible_2000_anonymous.

    .EXAMPLE
    Test-MtAnssiAdPreWindows2000AnonymousAccess

    Returns $true when Anonymous Logon is not a member, $false when it is, and $null when the
    test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.039.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.039',
        Title = 'The Pre-Windows 2000 Compatible Access group should not include Anonymous Logon',
        Product = 'ad',
        Feature = 'groups',
        Area = 'access-control',
        ResourceType = 'Group',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'T1087.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPreWindows2000AnonymousAccess'
    $adState = Get-MtADDomainState -Categories @('Domain')
    $groupName = 'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)'
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid 'S-1-5-32-554' -Name $groupName `
        -VerifyEmpty
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $group = $read.Group
    $note = $read.Note
    $anonymous = @($group.Member | Where-Object { $_.Sid -eq 'S-1-5-7' })
    $isIncomplete = $read.IsIncomplete
    $nestedError = $null
    if ($anonymous.Count -eq 0) {
        try {
            $nested = Get-MtAnssiAdNestedGroupMember -Evidence $adState.ProtocolEvidence `
                -RootSid 'S-1-5-32-554' -RootDn $group.DistinguishedName -DirectMember $group.Member
        } catch {
            $ctx = Get-MtAnssiAdReadContext -State $adState
            $msg = (Format-MtAnssiAdReadFailure -Subject "The nested members of $groupName" `
                    -ErrorRecord $_ -SafeIdentity $ctx.SafeIdentity) + $ctx.CredentialNote
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $msg
            return $null
        }
        $anonymous = @($nested.Member | Where-Object { $_.Sid -eq 'S-1-5-7' })
        $isIncomplete = $isIncomplete -or $nested.Incomplete
        $nestedError = $nested.Error
    }
    Write-Verbose "Members: $(@($group.Member).Count), Anonymous Logon: $($anonymous.Count)"
    if ($anonymous.Count -eq 0 -and $isIncomplete) {
        $reason = "No member of $groupName is Anonymous Logon (S-1-5-7) among those read. $note"
        if ($nestedError) {
            $reason += ' A nested group could not be read: ' + (Get-MtSafeMarkdown $nestedError)
        }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    if ($anonymous.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The Pre-Windows 2000 Compatible Access group does not include Anonymous Logon " +
            "(S-1-5-7). It has $(@($group.Member).Count) direct members. $note")
        return $true
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $anonymous -Column ([ordered]@{
            'Member of Pre-Windows 2000 Compatible Access' = { $_.DistinguishedName }
            'SID'                                          = { $_.Sid }
            'Containing group'                             = { $_.ContainingGroup ?? 'Direct' }
        })
    Add-MtTestResultDetail -Result (
        'The Pre-Windows 2000 Compatible Access group includes Anonymous Logon (S-1-5-7), which ' +
        'allows anonymous access to some of the content of Active Directory on the domain ' +
        "controllers. $note`n`n$table")
    return $false
}
