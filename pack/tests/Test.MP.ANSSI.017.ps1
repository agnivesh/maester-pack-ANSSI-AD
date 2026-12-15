function Test-MtAnssiAdFunctionalLevel {
    <#
    .SYNOPSIS
    ANSSI-AD-017: The forest functional level should be at least Windows Server 2016.

    .DESCRIPTION
    Rates the forest functional level against the thresholds of the ANSSI checkpoint
    vuln_functional_level. The severity of a failure is decided at run time:
    - below Windows Server 2008 R2 (level 4): ANSSI grade 1, Critical
    - below Windows Server 2012 R2 (level 6): ANSSI grade 3, Medium
    - below Windows Server 2016 (level 7): ANSSI grade 4, Low

    A passing test reports the most severe possible severity, the one the test declares.

    The test is skipped when the forest data was not returned or its functional level is unknown.

    .EXAMPLE
    Test-MtAnssiAdFunctionalLevel

    Returns $true when the forest functional level is Windows Server 2016 or later, $false when it
    is lower, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.017.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.017',
        Title = 'The forest functional level should be at least Windows Server 2016',
        Product = 'ad',
        Feature = 'domain-and-forest',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'High',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdFunctionalLevel'

    $thresholds = @(@{ Below = 4; Grade = 1 }, @{ Below = 6; Grade = 3 }, @{ Below = 7; Grade = 4 })
    $levelNames = @{ 0 = 'Windows 2000'; 1 = 'Windows Server 2003 interim'
        2 = 'Windows Server 2003'; 3 = 'Windows Server 2008'; 4 = 'Windows Server 2008 R2'
        5 = 'Windows Server 2012'; 6 = 'Windows Server 2012 R2'; 7 = 'Windows Server 2016'
        10 = 'Windows Server 2025' }

    $adState = Get-MtADDomainState -Categories @('Forest', 'Domain')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Forest'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $forestLevel = ConvertTo-MtAnssiAdFunctionalLevel -Mode $adState.Forest.ForestMode
    if ($null -eq $forestLevel) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The forest functional level was not found in the collected data.')
        return $null
    }

    $forestName = $levelNames[$forestLevel] ?? 'Windows Server 2016 or later'
    $grade = @($thresholds | Where-Object { $forestLevel -lt $_.Below })[0].Grade
    Write-Verbose "Forest functional level: $forestLevel, ANSSI grade: $grade"

    if ($null -eq $grade) {
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade $thresholds.Grade) -Result (
            "The forest functional level is $forestName (level $forestLevel).")
        return $true
    }

    $severity = Get-MtAnssiAdSeverity -Grade $grade
    $row = [PSCustomObject]@{ Name = $forestName; Level = $forestLevel; Severity = $severity }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($row) `
        -DefaultDomain ([string]$adState.Forest.Name) -Column ([ordered]@{
            'Scope'            = { 'Forest' }
            'Functional level' = { $_.Name }
            'Level'            = { $_.Level }
            'Severity'         = { $_.Severity }
        })

    $domainNote = ''
    $domainLevel = ConvertTo-MtAnssiAdFunctionalLevel -Mode $adState.Domain.DomainMode
    if ($null -ne $domainLevel) {
        $domainName = $levelNames[$domainLevel] ?? 'Windows Server 2016 or later'
        $domainNote = " The functional level of the domain is $domainName (level $domainLevel)."
    }

    $result = "The forest functional level is $forestName (level $forestLevel), below Windows " +
        "Server 2016 (level 7). A low functional level deprives the forest of important " +
        "security features.$domainNote`n`n$table"

    Add-MtTestResultDetail -Result $result -Severity $severity
    return $false
}
