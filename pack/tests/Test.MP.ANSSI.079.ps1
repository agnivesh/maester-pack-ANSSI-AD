function Test-MtAnssiAdDefaultGroupMemberUnprotected {
    <#
    .SYNOPSIS
    ANSSI-AD-079: Members of default groups with wide privileges should be in a protected group.

    .DESCRIPTION
    Some default groups give wide privileges but are not protected by adminSDHolder. This test
    takes two of them from Microsoft's documentation of the default groups, which says for each
    whether adminSDHolder protects it: Group Policy Creator Owners and Hyper-V Administrators
    (see Get-MtAnssiAdUnprotectedMember). It fails when an account, user or computer, enabled or
    disabled, is a member of one of them, directly, through nested groups or through its primary
    group, and of none of the groups that adminSDHolder protects (Microsoft's list of protected
    groups). Groups are found by SID.

    A member that cannot be followed cannot be assessed. When the protected groups may not be
    read completely, an account that looks unprotected may be protected, so it is not a finding:
    the test is skipped and names it. Hyper-V Administrators not being among the groups skips the
    test unless a finding exists. ANSSI lists this point as a warning, not as a vulnerability.
    Its English text is a wrong copy of the previous warning; this test follows the French text.

    Corresponds to the ANSSI Active Directory warning warning_privileged_members_builtin_notpriv.

    .EXAMPLE
    Test-MtAnssiAdDefaultGroupMemberUnprotected

    Returns $true when every member of these groups is in a protected group, $false when one is
    not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.079.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.079',
        Title = 'Members of default groups with wide privileges should be in a protected group',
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

    Write-Verbose 'Starting Test-MtAnssiAdDefaultGroupMemberUnprotected'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Configuration')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $view = Read-MtAnssiAdDefaultGroupMember -Privileged $privileged `
            -Evidence $adState.ProtocolEvidence
    } catch {
        $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
            -Subject 'The members of the default groups'
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $failure
        return $null
    }
    $found = Get-MtAnssiAdUnprotectedMember -Privileged $view
    if ("$($privileged.DomainSid)-520" -in $found.Absent) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The group Group Policy Creator Owners is not among the groups Maester returned, ' +
            'although every domain holds it: the identity may lack read access.')
        return $null
    }
    $finding = @($found.Finding); $unassessed = @($found.Unresolved)
    $doubt = Get-MtAnssiAdMemberListDoubt -Privileged $view -Placed @() `
        -Additional $found.Additional -CountPrimaryGroup
    if ($doubt) {
        $unassessed += $finding
        $finding = @()
    }
    $text = @{
        Unread = 'member(s) of the default groups could not be judged: they could not be ' +
        'followed, or the protected groups may not be read completely'
        Pass   = 'Every member of Group Policy Creator Owners and Hyper-V Administrators is in ' +
        'a protected group.'
        Fail   = "$($finding.Count) account(s) in default groups with wide privileges are in no " +
        'group that adminSDHolder protects, so it does not protect them.'
    }
    return Write-MtAnssiAdMemberVerdict -Privileged $view -Finding $finding `
        -Unassessed $unassessed -Doubt "$doubt $($found.Note)".Trim() -Text $text `
        -Column ([ordered]@{
            'Account'       = { $_.Item.SamAccountName }
            'Type'          = { $_.Kind }
            'Enabled'       = { $_.Item.Enabled }
            'Default group' = { $_.Group -join ', ' }
        })
}
