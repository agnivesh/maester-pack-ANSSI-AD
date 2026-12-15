function Test-MtAnssiAdRodcAllowedGroupEmpty {
    <#
    .SYNOPSIS
    ANSSI-AD-067: The Allowed RODC Password Replication Group should be empty.

    .DESCRIPTION
    Fails when the Allowed RODC Password Replication Group (the domain SID followed by 571) has
    a direct member. The group is in the password replication policy of every read-only domain
    controller (RODC) by default, so the passwords of its members can be cached on all of them.
    Accounts should instead be allowed through dedicated groups on the RODCs that need them.

    Maester does not collect group members, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The group is found by its SID, since its name is translated
    in localized installations.

    The test is skipped when the domain or its SID was not read, and when the group cannot be
    read or is not found. A group that shows no member, its default state, passes when the
    built-in Users group lists its members to the same identity, which shows that it can read
    group membership; otherwise the test is skipped.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_allowed_group.

    .EXAMPLE
    Test-MtAnssiAdRodcAllowedGroupEmpty

    Returns $true when the group is empty, $false when it has members, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.067.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.067',
        Title = 'The Allowed RODC Password Replication Group should be empty',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdRodcAllowedGroupEmpty'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $domainSid = Get-MtAnssiAdDomainSid -Domain $adState.Domain
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain'
    if (-not $reason -and -not $domainSid) {
        $reason = 'The SID of the domain was not read: the group is found by it.'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $read = Read-MtAnssiAdGroupMember -State $adState -Sid "$domainSid-571" `
        -Name 'the Allowed RODC Password Replication Group (RID 571)' -VerifyEmpty
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $member = @($read.Group.Member)
    Write-Verbose "Allowed RODC Password Replication Group members: $($member.Count)"
    if ($member.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The Allowed RODC Password Replication Group is empty. $($read.Note)")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($member | Sort-Object -Property DistinguishedName) `
        -Column ([ordered]@{
            'Member' = { $_.DistinguishedName }
            'SID'    = { $_.Sid ?? 'Not read' }
        })
    Add-MtTestResultDetail -Result (
        "The Allowed RODC Password Replication Group has $($member.Count) members. Their " +
        'passwords can be cached on every read-only domain controller of the domain. ' +
        "$($read.Note)`n`n$table")
    return $false
}
