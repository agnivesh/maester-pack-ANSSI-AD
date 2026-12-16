function Test-MtAnssiAdPrimaryGroupBelow1000 {
    <#
    .SYNOPSIS
    ANSSI-AD-031: No account should have a primary group below 1000 other than its default.

    .DESCRIPTION
    Fails when a user or computer account has a primaryGroupID lower than 1000 that is not the
    default of its type. Group IDs below 1000 are the built-in groups of the domain, such as Domain
    Admins (512), and are usually privileged. The primary group gives an implicit membership that
    does not appear in the member list of the group, so it can hide a privileged membership.

    Defaults: users 513 or 514, computers 515, writable domain controllers 516, read-only domain
    controllers 521. Disabled accounts are evaluated too. A group ID of 1000 or more that differs
    from the default is reported by ANSSI-AD-061.

    The computers come from Maester. Maester does not collect the primaryGroupID of users, so the
    pack reads them itself, on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester; the result names that identity.

    The test is skipped when the computers were not read or are empty. Users that could not be
    read, and accounts whose primary group or type was not read, are not assessed: the test is
    skipped with the reason when it finds nothing, and gives the reason when it fails. Accounts
    that hide their class are found by their account type or their primary group. The test does
    not pass in List Object mode, where an account can be hidden without a trace.

    Corresponds to the ANSSI Active Directory checkpoint vuln_primary_group_id_1000.

    .EXAMPLE
    Test-MtAnssiAdPrimaryGroupBelow1000

    Returns $true when no account has a non-default primary group below 1000, $false when
    one has, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.031.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.031',
        Title = 'No account should have a non-default primary group below 1000',
        Product = 'ad',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrimaryGroupBelow1000'

    $adState = Get-MtADDomainState -Categories @('Computers', 'Configuration')
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Computers'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $scope = Get-MtAnssiAdPrimaryGroupScope -State $adState
    $findings = @($scope.Assessment.Where({
                $_.IsDeviation -eq $true -and $_.PrimaryGroupId -lt 1000 }))
    Write-Verbose "Accounts: $($scope.Assessment.Count), findings: $($findings.Count)"

    if ($findings.Count -eq 0 -and -not $scope.Complete) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $scope.Detail
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $($scope.Accounts) has a primary group below 1000 other than the " +
            "default of its type. $($scope.Limit) $($scope.Detail)")
        return $true
    }

    # Group names only label the findings. Fetch them separately and best-effort: asking for
    # them with the assessment data would make Maester reconnect for the uncached categories
    # and discard the assembled state (cached computers included) when that reconnect fails.
    $enrichedState = $adState
    try {
        $enrichment = Get-MtADDomainState -Categories @('Domain', 'Groups')
        if ($null -ne $enrichment) { $enrichedState = $enrichment }
    } catch {
        $enrichedState = $adState
    }
    $groupMap = Get-MtAnssiAdPrimaryGroupMap -State $enrichedState
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @(
        $findings | Sort-Object -Property PrimaryGroupId, Name) -Column ([ordered]@{
            'Account'          = { $_.Name }
            'Type'             = { $_.Type }
            'Enabled'          = { $_.Enabled }
            'Primary group ID' = { $_.PrimaryGroupId }
            'Primary group'    = {
                Resolve-MtAnssiAdPrimaryGroupName -PrimaryGroupId $_.PrimaryGroupId `
                    -GroupMap $groupMap
            }
            'Expected'         = { $_.Expected }
        })
    $result = "$($findings.Count) of $($scope.Accounts) have a primary group below 1000 that is " +
        'not the default of their type. Such a group is usually privileged, and the membership ' +
        'through the primary group does not appear in the member list of the group. ' +
        "$($scope.Detail)`n`n$table"
    Add-MtTestResultDetail -Result $result
    return $false
}
