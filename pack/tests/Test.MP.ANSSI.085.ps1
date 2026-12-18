function Test-MtAnssiAdDnsZoneDuplicated {
    <#
    .SYNOPSIS
    ANSSI-AD-085: A DNS zone should be stored in a single Active Directory partition.

    .DESCRIPTION
    Fails when the same zone name is stored in more than one partition: CN=System of the domain,
    DomainDnsZones, ForestDnsZones or a custom application partition. The DNS server of the domain
    then probably logs event 4515, and it is unclear which copy answers.

    The pack reads the zones itself, as the identity running Maester, on the domain controller of
    Maester's connection. It reads the partitions that this controller holds. Zones of a partition
    that it does not hold, or of another domain, are not compared. Conflict objects (CNF), the
    RootDNSServers root hints and the objects whose name starts with two dots (trust anchors and
    deleted zones) are not judged.

    ANSSI lists this point as a warning, not as a vulnerability. The test is skipped when the
    zones cannot be read, or when it finds nothing but a partition or an object was not assessed.

    Corresponds to the ANSSI Active Directory warning warning_dnszone_duplicated_zones.

    .EXAMPLE
    Test-MtAnssiAdDnsZoneDuplicated

    Returns $true when no zone is stored twice, $false when one is, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.085.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.085',
        Title = 'A DNS zone should be stored in a single Active Directory partition',
        Product = 'ad',
        Feature = 'dns',
        Area = 'infrastructure',
        ResourceType = 'DnsZone',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDnsZoneDuplicated'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $scope = Get-MtAnssiAdDnsZoneScope -State $adState
    $read = $null
    if (-not $scope.Reason) {
        $read = Read-MtAnssiAdDnsZone -State $adState -Scope $scope
    }
    $reason = $scope.Reason ?? $read.Reason
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $zones = @($read.Row)
    $result = Get-MtAnssiAdDuplicateDnsZone -Zone $zones
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = @(Get-MtAnssiAdDuplicateDnsZoneGap -Scope $scope -Read $read -Result $result `
            -ListObjectGap $listObject.Gap) -join ' '
    $ignored = "Not judged: $($result.Conflict) conflict object(s), $($result.RootHint) " +
        "RootDNSServers object(s), $($result.Internal) object(s) whose name starts with two dots."
    $note = "$($scope.Note)$($read.Note) $($listObject.Note) $ignored".Trim()
    $found = @($result.Duplicate)
    Write-Verbose "DNS zones: $($zones.Count), stored in several partitions: $($found.Count)"

    if ($found.Count -eq 0 -and $gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$gap $note"
        return $null
    }
    if ($found.Count -eq 0) {
        Add-MtTestResultDetail -Result ("None of the $($zones.Count) DNS objects read is a zone " +
            "stored in more than one partition. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $found `
        -DefaultDomain $scope.DnsRoot -Column ([ordered]@{
            'Zone'      = { $_.Name }
            'Stored in' = { $_.Place -join '; ' }
        })
    Add-MtTestResultDetail -Result ("$($found.Count) DNS zone(s) are stored in more than one " +
        'partition. Keep one copy of each zone, after a backup. The DNS server probably logs ' +
        'event 4515 for these zones. ANSSI lists this as a warning, not as a vulnerability. ' +
        "$gap $note`n`n$table")
    return $false
}
