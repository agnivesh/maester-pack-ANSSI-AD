function Test-MtAnssiAdLapsConfidential {
    <#
    .SYNOPSIS
    Additional check 109: The LAPS password attributes must stay confidential.

    .DESCRIPTION
    Reads the schema for the attributes of Windows LAPS and of the older Microsoft LAPS that hold
    a local administrator password, and fails when one of them lacks the confidential bit (0x80)
    in its searchFlags. The severity is High when a clear-text attribute lacks it and Medium when
    only encrypted attributes do. Without the bit, everybody who can read the computer object can read the
    password, or the encrypted password for an encrypted attribute. The result table shows the
    attributes without the bit.

    This check is not part of the ANSSI checklist.

    The test passes when the schema has none of these attributes, and says so. It is skipped when
    the schema could not be read, when a returned attribute cannot be assessed (searchFlags
    missing, or a base schema attribute, where the directory ignores the bit), or when List Object
    mode may hide an attribute and none is exposed.

    .EXAMPLE
    Test-MtAnssiAdLapsConfidential

    Returns $true when every LAPS password attribute is confidential or the schema has none,
    $false when one is not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.109.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.109',
        Title = 'The LAPS password attributes should stay confidential',
        Product = 'ad',
        Feature = 'schema',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1552.006',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdLapsConfidential'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'RootDSE'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    $read = Read-MtAnssiAdLapsAttribute -State $adState -SafeIdentity $context.SafeIdentity
    if ($read.Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Gap
        return $null
    }

    $judged = Get-MtAnssiAdLapsAttributeFinding -Row $read.Row
    $exposed = @($judged.Exposed)
    $unassessed = @($judged.Unassessed)
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $readNote = "The pack read the schema as $($context.SafeIdentity)$($context.CredentialNote)."
    $unassessedNote = ''
    if ($unassessed.Count -gt 0) {
        $names = ($unassessed | ForEach-Object { "$(Get-MtSafeMarkdown $_.Name) ($($_.Reason))" })
        $unassessedNote = "$($unassessed.Count) LAPS attribute(s) could not be assessed: " +
            "$($names -join '; ')."
    }
    Write-Verbose "LAPS attributes: exposed $($exposed.Count), not assessed $($unassessed.Count)"

    if ($exposed.Count -gt 0) {
        $exposure = Format-MtAnssiAdLapsExposure -Exposed $exposed
        $parts = @($exposure.Text, $unassessedNote, $listObject.Gap, $readNote) |
            Where-Object { $_ }
        Add-MtTestResultDetail -Severity $exposure.Severity `
            -Result "$($parts -join ' ')`n`n$($exposure.Table)"
        return $false
    }

    $doubt = @($unassessedNote, $listObject.Gap) | Where-Object { $_ }
    if ($doubt.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason "$($doubt -join ' ') $readNote"
        return $null
    }

    if (@($judged.Protected).Count -eq 0) {
        Add-MtTestResultDetail -Result ('The schema has no LAPS password attribute, so there ' +
            "is nothing to expose. $readNote")
        return $true
    }
    $shown = (@($judged.Protected | ForEach-Object { Get-MtSafeMarkdown $_.Name }) -join ', ')
    Add-MtTestResultDetail -Result ("Every LAPS password attribute of the schema has the " +
        "confidential bit (0x80): $shown. $readNote")
    return $true
}
