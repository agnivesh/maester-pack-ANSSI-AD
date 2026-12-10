function Test-MtAnssiAdPrimaryGroupModified {
    <#
    .SYNOPSIS
    ANSSI-AD-061: No account should have a modified primary group.

    .DESCRIPTION
    Fails when a computer account has a primaryGroupID that is not the default of its type. The
    primary group gives an implicit membership that does not appear in the member list of the
    group in some interfaces, so a modified value can hide a group membership.

    Defaults: computers 515, writable domain controllers 516, read-only domain controllers 521.
    Disabled accounts are evaluated too: the hidden membership applies as soon as the account is
    enabled. The test reports every modified value; the accounts whose value is below 1000,
    usually a privileged group, are also reported by the more severe test ANSSI-AD-031.

    User accounts are not assessed: Maester core does not collect their primaryGroupID.

    The test is skipped when the computers were not read or are empty. A computer whose primary
    group or type was not read is not assessed: the test is skipped with their number when it
    finds nothing, and gives their number when it fails.

    Corresponds to the ANSSI Active Directory checkpoint vuln_primary_group_id_nochange.

    .EXAMPLE
    Test-MtAnssiAdPrimaryGroupModified

    Returns $true when every computer account has the default primary group of its type, $false
    when one has not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdPrimaryGroupModified
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.061',
        Title = 'No account should have a modified primary group',
        Product = 'ad',
        Feature = 'groups',
        Area = 'access-control',
        ResourceType = 'Computer',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPrimaryGroupModified'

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
    $findings = @($assessment.Where({ $_.IsDeviation -eq $true }))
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
            "All $($assessment.Count) computer accounts have the default primary group of their " +
            "type. $usersNote")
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
        'that is not the default of their type. The membership through the primary group does ' +
        'not appear in the member list of the group in some interfaces, so it can hide a group ' +
        "membership.$note $usersNote`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
