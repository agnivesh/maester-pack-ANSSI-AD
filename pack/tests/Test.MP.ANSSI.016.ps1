function Test-MtAnssiAdDsHeuristicsDangerousValue {
    <#
    .SYNOPSIS
    ANSSI-AD-016: The dSHeuristics attribute should not enable insecure directory settings.

    .DESCRIPTION
    Reports the dangerous settings in the dSHeuristics attribute of the directory service. The
    severity of a failure is decided at run time: it is the severity of the most severe ANSSI
    grade among the settings found:
    - grade 1, Critical: fAllowAnonNSPI or dwAdminSDExMask is not 0.
    - grade 2, High: fLDAPBlockAnonOps is 2, DoNotVerifyUPNAndOrSPNUniqueness or
      DisableConfidentialAttributeEncryptionRequirements is not 0, or
      AttributeAuthorizationOnLDAPAdd or BlockOwnerImplicitRights is 2.
    - grade 4, Low: AttributeAuthorizationOnLDAPAdd or BlockOwnerImplicitRights is not explicitly 1.

    A passing test reports the most severe possible severity, which is also the severity the test
    declares.

    The test is skipped when the directory configuration was not returned by the domain controller.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dsheuristics_bad.

    .EXAMPLE
    Test-MtAnssiAdDsHeuristicsDangerousValue

    Returns $true when dSHeuristics holds no dangerous setting, $false when it does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.016.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.016',
        Title = 'The dSHeuristics attribute should not enable insecure directory settings',
        Product = 'ad',
        Feature = 'directory-configuration',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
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

    Write-Verbose 'Starting Test-MtAnssiAdDsHeuristicsDangerousValue'

    $mostSevere = Get-MtAnssiAdSeverity -Grade 1, 2, 4

    $adState = Get-MtADDomainState -Categories @('Configuration', 'Forest')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Configuration'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $dsHeuristics = $adState.Configuration.DsHeuristics
    $findings = @(Get-MtAnssiAdDsHeuristicsFinding -DsHeuristics $dsHeuristics)
    Write-Verbose "Dangerous dSHeuristics settings: $($findings.Count)"

    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Severity $mostSevere -Result (
            'The dSHeuristics attribute holds no dangerous setting.')
        return $true
    }

    $severity = Get-MtAnssiAdSeverity -Grade @($findings | ForEach-Object { $_.Grade })
    $forestName = if ($null -ne $adState.Forest) { [string]$adState.Forest.Name } else { '' }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -DefaultDomain $forestName `
        -Column ([ordered]@{
            'Setting'           = { $_.Setting }
            'Position'          = { $_.Position }
            'Value'             = { $_.Value }
            'Recommended value' = { $_.Recommended }
            'Severity'          = { Get-MtAnssiAdSeverity -Grade $_.Grade }
        })

    $current = 'not set'
    if (-not [string]::IsNullOrEmpty($dsHeuristics)) { $current = Get-MtSafeMarkdown $dsHeuristics }

    $result = "Found $($findings.Count) dangerous dSHeuristics setting(s). The current value of " +
        "the attribute is $current.`n`n$table"

    Add-MtTestResultDetail -Result $result -Severity $severity
    return $false
}
