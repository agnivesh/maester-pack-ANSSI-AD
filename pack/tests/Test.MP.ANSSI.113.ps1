function Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup {
    <#
    .SYNOPSIS
    Additional check 113: Non-DC computer accounts and broad default groups in privileged groups.

    .DESCRIPTION
    Checks all 11 ANSSI privileged groups (direct membership, nested group membership, and
    primaryGroupID) for non-DC computer accounts and broad default groups or well-known
    principals (Domain Computers, Domain Users, Domain Guests, Guest, Users, Guests,
    Pre-Windows 2000 Compatible Access, Authenticated Users, Everyone, Anonymous Logon,
    Network, and Interactive).

    Writable domain controller computer accounts are exempted; read-only domain controllers
    (RODCs) in privileged groups are flagged. Managed service accounts (gMSA, sMSA, dMSA) are
    excluded. When a broad default group is nested in a privileged group, it is reported once as
    a broad group rather than flooding the report with every member workstation.

    The test is skipped when privileged group membership or domain controller data cannot be
    retrieved, or when no findings exist and the membership list may be incomplete.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup

    Returns $true when no non-DC computer account or broad default group is a member of a
    privileged group, $false when one is found, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.113.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.113',
        Title = 'Privileged groups should exclude non-DC computers and broad groups',
        Product = 'ad',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedNonDcComputerOrBroadGroup'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'DomainControllers', 'ServiceAccounts')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    $reason = $privileged.Reason
    if (-not $reason) {
        $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'DomainControllers'
    }
    if (-not $reason) {
        $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    }
    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    if (-not $reason -and $controllers.Count -eq 0) {
        $reason = 'No domain controller computer account was found in the collected data.'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $reach = Get-MtAnssiAdTrustedReach -Privileged $privileged
    $trusteeName = Get-MtAnssiAdTrusteeName `
        -Principal @($adState.Users + $adState.Computers + $adState.Groups)
    $msaClass = Get-MtAnssiAdCandidateObjectClass -Privileged $privileged `
        -Controller $controllers -ServiceAccount @($adState.ServiceAccounts) `
        -Evidence $adState.ProtocolEvidence
    $result = Get-MtAnssiAdPrivilegedBroadAndComputerMember -Privileged $privileged `
        -Controller $controllers -Reach $reach -TrusteeName $trusteeName `
        -ServiceAccount @($adState.ServiceAccounts) -ClassByDn $msaClass.ClassByDn `
        -UnreadClassDn $msaClass.Failed

    $placed = @($reach.Broad | ForEach-Object { [string]$_.Dn } | Where-Object { $_ })
    $doubt = Get-MtAnssiAdMemberListDoubt -Privileged $privileged -Placed $placed `
        -CountPrimaryGroup
    if (@($reach.NoSid).Count -gt 0) {
        $noSidNames = @($reach.NoSid | Select-Object -First 3 |
                ForEach-Object { Get-MtSafeMarkdown $_ }) -join ', '
        $more = if ($reach.NoSid.Count -gt 3) { ", and $($reach.NoSid.Count - 3) more" }
        $noSidNote = "$($reach.NoSid.Count) member(s) of privileged groups could not be " +
        "checked for a broad SID because their SID was not read ($noSidNames$more)."
        $doubt = @($doubt, $noSidNote) -ne '' -join ' '
    }
    $finding = @($result.Finding | Sort-Object -Property Type, Member)
    $unassessed = @($result.Unassessed)

    $text = @{
        Skip   = 'The privileged groups could not be checked completely.'
        Unread = 'computer account(s) in privileged groups could not be assessed because ' +
        'their SID, userAccountControl, or objectClass was not read'
        Pass   = 'No non-DC computer account or broad default group is a member of a ' +
        'privileged group.'
        Fail   = "$($finding.Count) non-DC computer account(s) or broad default group(s) are " +
        'members of privileged groups.'
    }
    return Write-MtAnssiAdMemberVerdict -Privileged $privileged -Finding $finding `
        -Unassessed $unassessed -Doubt $doubt -Text $text -Column ([ordered]@{
            'Member'             = { $_.Member }
            'Type'               = { $_.Type }
            'Enabled'            = { $_.Enabled }
            'Privileged through' = { $_.Group -join ', ' }
        })
}
