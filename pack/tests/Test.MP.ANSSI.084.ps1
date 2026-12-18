function Test-MtAnssiAdFutureObjectDate {
    <#
    .SYNOPSIS
    ANSSI-AD-084: No object should be created or changed later than the domain controller's time.

    .DESCRIPTION
    Fails when an object of the domain, configuration or schema partition has a whenCreated or
    whenChanged later than the current time of the domain controller plus 5 minutes, the default
    tolerance of Kerberos for clock skew. These dates are set by the domain controller at the time
    of the operation, so a later date comes from a clock that was wrong or from someone who
    changed the timestamps (timestomping), which falsifies the timeline of an investigation.

    The pack reads the time of the domain controller (currentTime of its root DSE) and asks the
    controller for the objects after that time, as the identity running Maester; the result names
    the controller and that identity. whenChanged is not replicated: another domain controller
    may hold other values. Application partitions (DomainDnsZones, ForestDnsZones) are not read.

    ANSSI lists this point as a warning, not as a vulnerability. The test is skipped when the
    time or a partition cannot be read and nothing is found.

    Corresponds to the ANSSI Active Directory warning warning_misc_metadata_date.

    .EXAMPLE
    Test-MtAnssiAdFutureObjectDate

    Returns $true when no object is dated in the future, $false when one is, and $null when the
    test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.084.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.084',
        Title = 'No object should be dated later than the domain controller time',
        Product = 'ad',
        Feature = 'directory',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1070.006',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdFutureObjectDate'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'RootDSE'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $clock = Read-MtAnssiAdDirectoryTime -Evidence $adState.ProtocolEvidence
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
                -Subject 'The time of the domain controller')
        return $null
    }
    $limit = $clock.Time.AddMinutes(5)
    $stamp = $limit.AddSeconds(1).ToString('yyyyMMddHHmmss', [cultureinfo]::InvariantCulture) +
        '.0Z'
    $filter = "(|(whenCreated>=$stamp)(whenChanged>=$stamp))"
    $server = Get-MtSafeMarkdown ([string]$clock.Server)

    $partition = [ordered]@{
        'The domain partition'        = [string]$adState.RootDSE.DefaultNamingContext
        'The configuration partition' = [string]$adState.RootDSE.ConfigurationNamingContext
        'The schema partition'        = [string]$adState.RootDSE.SchemaNamingContext
    }
    $gap = [System.Collections.Generic.List[string]]::new()
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($name in $partition.Keys) {
        $base = $partition[$name]
        if (-not $base) {
            $gap.Add("$name was not returned by the root DSE, so it was not read.")
            continue
        }
        try {
            $rows.AddRange([object[]]@(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                        -SearchBase $base -Filter $filter `
                        -Attribute @('whenCreated', 'whenChanged')))
        } catch {
            $gap.Add((Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                        -SafeIdentity $context.SafeIdentity `
                        -Subject "The objects of $(Get-MtSafeMarkdown $base)"))
        }
    }
    $future = Get-MtAnssiAdFutureDateObject -Row $rows.ToArray() -Limit $limit
    $found = @($future.Object)
    if ($future.Unparsed -gt 0) {
        $gap.Add("$($future.Unparsed) object(s) returned a date the pack cannot read, so they " +
            'were not assessed.')
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    if ($listObject.Gap) { $gap.Add($listObject.Gap) }

    $shownTime = $clock.Time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
    $note = "The time of $server was $shownTime UTC, and the limit 5 minutes later. whenChanged " +
        'is not replicated: only the values this controller holds were read. The pack read ' +
        "the domain, configuration and schema partitions as $($context.SafeIdentity). " +
        "$($listObject.Note)".Trim()
    Write-Verbose "Objects dated in the future: $($found.Count), gaps: $($gap.Count)"

    if ($found.Count -eq 0 -and $gap.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason "$($gap -join ' ') $note"
        return $null
    }
    if ($found.Count -eq 0) {
        Add-MtTestResultDetail -Result ('No object of the domain, configuration or schema ' +
            "partition has a creation or change date later than the limit. $note")
        return $true
    }

    $utc = {
        param($Date)
        if ($null -ne $Date) {
            $Date.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture)
        }
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $found -Column ([ordered]@{
            'Object'               = { $_.Name }
            'Date after the limit' = { $_.Which }
            'whenCreated (UTC)'    = { & $utc $_.Created }
            'whenChanged (UTC)'    = { & $utc $_.Changed }
        })
    Add-MtTestResultDetail -Result ("Found $($found.Count) object(s) with a creation or change " +
        'date later than the time of the domain controller plus 5 minutes. A clock that was ' +
        'wrong, or a change of the timestamps, can cause this. ANSSI lists this as a warning, ' +
        "not as a vulnerability. $($gap -join ' ') $note`n`n$table")
    return $false
}
