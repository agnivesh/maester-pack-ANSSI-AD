function Test-MtAnssiAdSidHistoryDangerous {
    <#
    .SYNOPSIS
    ANSSI-AD-053: No SID history should hold a well-known or privileged SID.

    .DESCRIPTION
    Fails when the sIDHistory attribute of a user, computer or group holds a well-known SID
    (not starting with S-1-5-21), a privileged domain SID (S-1-5-21-a-b-c-rid with RID below 1000),
    or the SID of a privileged account or group of the domain (Get-MtAnssiAdPrivilegedAccount).
    The privileged list is read only when an object has a SID history; an incomplete or unavailable
    list never removes a finding and never skips the test, and is stated in the result.

    Other domain SIDs (RID >= 1000) are not reported. Unreadable or unparseable SID history values
    prevent a pass. Disabled accounts are included. Skipped if no user, computer or group is read.
    Corresponds to the ANSSI Active Directory checkpoint vuln_sidhistory_dangerous.

    .EXAMPLE
    Test-MtAnssiAdSidHistoryDangerous

    Returns $true when no dangerous SID is found, $false when one is, $null when skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.053.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.053',
        Title = 'No SID history should hold a well-known or privileged SID',
        Product = 'ad',
        Feature = 'users',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'High',
        Mitre = 'T1134.005',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdSidHistoryDangerous'
    $riskLabel = @{
        WellKnown = 'Well-known SID'; PrivilegedDomain = 'Privileged domain SID'
        PrivilegedList = 'Privileged account or group of this domain'
    }
    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Users', 'Computers', 'Groups'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }
    $all = @($adState.Users) + @($adState.Computers) + @($adState.Groups)
    if ($all.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason 'No user, computer or group was found in the collected data.'
        return $null
    }
    $objects = @(Get-MtAnssiAdSidHistoryObject -User $adState.Users -Computer $adState.Computers `
            -Group $adState.Groups)
    $privilegedSid = @(); $listNote = ''
    if ($objects.Count -gt 0) {
        $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
        $privilegedSid = @(Get-MtAnssiAdPrivilegedSid -Privileged $privileged)
        $listNote = Format-MtAnssiAdSidHistoryListNote -Privileged $privileged
    }
    $dangerous = @(Get-MtAnssiAdDangerousSidHistory -Object $objects -PrivilegedSid $privilegedSid)
    Write-Verbose "With SID history: $($objects.Count), dangerous SIDs: $($dangerous.Count)"

    $unread = Get-MtAnssiAdSidHistoryUnreadReason -Object $all -Found $objects
    $modeNote = Get-MtAnssiAdListObjectNote -State $adState
    $notes = (@($unread, $listNote, $modeNote) | Where-Object { $_ }) -join ' '
    if ($dangerous.Count -eq 0) {
        if ($unread) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $notes
            return $null
        }
        return Write-MtAnssiAdListPass -State $adState -Result (
            ("None of the $($objects.Count) users, computers and groups with a SID history has " +
            "a well-known or privileged SID in it. $listNote").TrimEnd())
    }

    $affected = @($dangerous | Group-Object -Property Type, Name, DistinguishedName).Count
    $column = [ordered]@{
        Type = { $_.Type }; Name = { $_.Name }; SID = { $_.Sid }
        Risk = { $riskLabel[$_.Risk] }
        'Last logon' = { Format-MtAnssiAdDate $_.LastLogonDate -NullText 'n/a' }
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -Column $column `
        -InputObject @($dangerous | Sort-Object -Property Risk, Type, Name)
    $result = ("$affected users, computers and groups have an unexpected SID in their SID " +
        'history, a well-known SID, a privileged domain SID or the SID of a privileged account ' +
        'or group of this domain. An attacker can use it to grant themselves illegitimate ' +
        "access rights. $notes").TrimEnd() + "`n`n$table"
    Add-MtTestResultDetail -Result $result
    return $false
}
