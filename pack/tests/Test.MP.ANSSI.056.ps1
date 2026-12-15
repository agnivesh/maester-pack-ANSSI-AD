function Test-MtAnssiAdPreWindows2000AdditionalMember {
    <#
    .SYNOPSIS
    ANSSI-AD-056: Pre-Windows 2000 Compatible Access should only include Authenticated Users.

    .DESCRIPTION
    Fails when the built-in group Pre-Windows 2000 Compatible Access (S-1-5-32-554) has a direct
    member other than Authenticated Users (S-1-5-11). Additional members grant access to some RPC
    calls, and Everyone in the group can extend that access to anonymous users when a system
    parameter lets Everyone include them.

    Maester does not collect group members, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The group is found by its SID, and each member is judged by
    the SID the directory holds for it. A member of another domain of the forest cannot be
    Authenticated Users and is reported. Anonymous Logon is reported here too, and by the more
    severe ANSSI-AD-039. A group that shows no member passes when the built-in Users group lists
    its members to the same identity; otherwise the test is skipped.

    The test is skipped when the group cannot be read or is not found, and when no additional
    member was found but a member of the domain was read without its SID, or the group does not
    list every member to the identity.

    Corresponds to the ANSSI Active Directory checkpoint vuln_compatible_2000_not_default.

    .EXAMPLE
    Test-MtAnssiAdPreWindows2000AdditionalMember

    Returns $true when the group has no member besides Authenticated Users, $false when it has,
    and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.056.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.056',
        Title = 'Pre-Windows 2000 Compatible Access should only include Authenticated Users',
        Product = 'ad',
        Feature = 'groups',
        Area = 'access-control',
        ResourceType = 'Group',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'T1087.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPreWindows2000AdditionalMember'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $read = Read-MtAnssiAdGroupMember -State $adState -Sid 'S-1-5-32-554' `
        -Name 'the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)' -VerifyEmpty
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $wellKnown = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-7' = 'Anonymous Logon' }
    $extra = @(foreach ($member in $read.Group.Member) {
            if ($member.Sid -eq 'S-1-5-11' -or $read.Unread -contains $member) { continue }
            [pscustomobject]@{
                DistinguishedName = $member.DistinguishedName
                Identity          = $wellKnown[[string]$member.Sid]
                Sid               = $member.Sid ?? 'Not read: a member of another domain'
            }
        })
    Write-Verbose "Members: $(@($read.Group.Member).Count), additional: $($extra.Count)"

    if ($extra.Count -eq 0 -and $read.IsIncomplete) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "No additional member was found among the members read. $($read.Note)")
        return $null
    }
    if ($extra.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            'The Pre-Windows 2000 Compatible Access group has no member besides Authenticated ' +
            "Users. $($read.Note)")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($extra | Sort-Object -Property DistinguishedName) `
        -Column ([ordered]@{
            'Member'   = { $_.DistinguishedName }
            'Identity' = { $_.Identity }
            'SID'      = { $_.Sid }
        })
    Add-MtTestResultDetail -Result (
        "The Pre-Windows 2000 Compatible Access group has $($extra.Count) members besides " +
        'Authenticated Users. They are granted access to some RPC calls, and Everyone in the ' +
        'group can give that access to anonymous users when a system parameter lets Everyone ' +
        "include them. $($read.Note)`n`n$table")
    return $false
}
