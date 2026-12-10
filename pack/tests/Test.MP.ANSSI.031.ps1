function Test-MtAnssiAdPrimaryGroupBelow1000 {
    <#
    .SYNOPSIS
    ANSSI-AD-031: No account should have a primary group below 1000 other than its default.

    .DESCRIPTION
    Fails when a computer account has a primaryGroupID lower than 1000 that is not the default of
    its type. Group IDs below 1000 are the built-in groups of the domain, such as Domain Admins
    (512), and are usually privileged. The primary group gives an implicit membership that does
    not appear in the member list of the group, so it can hide a privileged membership.

    Defaults: computers 515, writable domain controllers 516, read-only domain controllers 521.
    Disabled accounts are evaluated too: the hidden membership applies once they are enabled. A
    group ID of 1000 or more that differs from the default is reported by ANSSI-AD-061.

    User accounts are not assessed: Maester core does not collect their primaryGroupID.

    The test is skipped when the computers were not read or are empty. A computer whose primary
    group or type was not read is not assessed: the test is skipped with their number when it
    finds nothing, and gives their number when it fails.

    Corresponds to the ANSSI Active Directory checkpoint vuln_primary_group_id_1000.

    .EXAMPLE
    Test-MtAnssiAdPrimaryGroupBelow1000

    Returns $true when no computer account has a non-default primary group below 1000, $false
    when one has, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdPrimaryGroupBelow1000
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.031',
        Title = 'No account should have a non-default primary group below 1000',
        Product = 'ad',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'Computer',
        Severity = 'High',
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

    $adState = Get-MtADDomainState -Categories @('Computers')
    $usersNote = 'User accounts are not assessed: Maester core does not collect their ' +
    'primaryGroupID.'

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Computers'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$reason $usersNote"
        return $null
    }

    $assessment = @(Get-MtAnssiAdPrimaryGroupAssessment -Computer $adState.Computers)
    $unassessed = @($assessment.Where({ -not $_.Assessed })).Count
    $findings = @($assessment.Where({ $_.IsDeviation -eq $true -and $_.PrimaryGroupId -lt 1000 }))
    Write-Verbose "Computers: $($assessment.Count), findings: $($findings.Count)"
    $unassessedText = "$unassessed of $($assessment.Count) computer accounts could not be " +
    'assessed: their primaryGroupID or their userAccountControl attribute was not read.'

    if ($findings.Count -eq 0 -and $unassessed -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$unassessedText $usersNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $($assessment.Count) computer accounts has a primary group below 1000 " +
            "other than the default of its type. $usersNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property PrimaryGroupId, Name) `
        -Column ([ordered]@{
            'Account'          = { $_.Name }
            'Type'             = { $_.Type }
            'Enabled'          = { $_.Enabled }
            'Primary group ID' = { $_.PrimaryGroupId }
            'Expected'         = { $_.Expected }
        })

    $note = if ($unassessed -gt 0) { " $unassessedText" } else { '' }
    $result = "$($findings.Count) of $($assessment.Count) computer accounts have a primary group " +
        'below 1000 that is not the default of their type. Such a group is usually privileged, ' +
        'and the membership through the primary group does not appear in the member list of the ' +
        "group.$note $usersNote`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
