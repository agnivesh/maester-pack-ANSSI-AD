function Test-MtAnssiAdPrivilegedMemberCount {
    <#
    .SYNOPSIS
    ANSSI-AD-032: The domain should not have too many privileged accounts.

    .DESCRIPTION
    Counts the privileged accounts of the domain, each once, and fails when there are more than
    50, or more than 3 per domain of the forest when that is higher. The built-in Administrator
    account (RID 500) and the domain controller accounts are not counted, as ANSSI says. In one
    domain sAMAccountName is unique, so ANSSI's level 1 count (deduplicated by sAMAccountName)
    and level 2 count (distinct accounts) coincide here: an over-limit result is level 1.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount). The pack reads the members of
    the groups and the primary groups of the users itself, as the identity running Maester; the
    result names that identity.

    The test is skipped when the privileged accounts cannot be listed, or when it finds nothing
    but the count is under the limit and the list may be incomplete.

    Corresponds to the ANSSI Active Directory checkpoint vuln_privileged_members.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedMemberCount

    Returns $true when the count is within the limit, $false when it is over, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.032.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.032',
        Title = 'The domain should not have too many privileged accounts',
        Product = 'ad',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'High',
        Mitre = 'T1078.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedMemberCount'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'DomainControllers', 'Forest')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    $reason = $privileged.Reason
    if (-not $reason) {
        $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    }
    $domains = @($adState.Forest.Domains | Where-Object { $_ }).Count
    if (-not $reason -and $domains -eq 0) {
        $reason = 'The domains of the forest were not read (Forest not returned or empty), so ' +
        'the limit cannot be set.'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    $counted = @(Select-MtAnssiAdCountedPrivilegedAccount -Privileged $privileged `
            -Controller $controllers)
    $limit = [Math]::Max(50, 3 * $domains)
    $names = Get-MtAnssiAdDomainNameText -Domain $adState.Forest.Domains
    $summary = "The domain has $($counted.Count) privileged accounts. The limit is $limit (50, " +
    "or 3 per domain of the $domains-domain forest ($names) when that is higher)."
    if ($privileged.RootNote) {
        $summary += ' The count leaves out the Enterprise Admins of the forest root domain.'
    }
    # ANSSI rates this checkpoint at level 1 when the count deduplicated by sAMAccountName is
    # over the limit and at level 2 when only the distinct count is, both forest-wide. In one
    # domain sAMAccountName is unique, so the two counts coincide and the forest deduplicated
    # count is at least this domain's: an over-limit result here therefore fails level 1.
    $finding = @()
    $severity = Get-MtAnssiAdSeverity -Grade 1, 2
    if ($counted.Count -gt $limit) {
        $finding = $counted
        $severity = Get-MtAnssiAdSeverity -Grade 1
    }
    $byGroup = @($counted | ForEach-Object { $_.Group } | Where-Object { $_ } |
            Group-Object | Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, Name)
    $leadTable = ''
    if ($byGroup.Count -gt 0) {
        $leadTable = ConvertTo-MtAnssiAdMarkdownTable -InputObject $byGroup -Column ([ordered]@{
                'Privileged group' = { $_.Name }
                'Accounts'         = { $_.Count }
            })
    }
    $text = @{
        Scope  = 'privileged accounts'
        Unread = ''
        Skip   = "$summary The list of accounts may be incomplete, so the count may be too low."
        Pass   = $summary
        Fail   = "ANSSI level 1 ($severity): $summary That is too many to keep track of: " +
        'review who really needs these rights.'
    }
    return Write-MtAnssiAdPrivilegedVerdict -Privileged $privileged -Finding $finding `
        -Unassessed 0 -Total $counted.Count -Text $text -Severity $severity -LeadTable $leadTable
}
