function Test-MtAnssiAdDnsZoneInsecureUpdate {
    <#
    .SYNOPSIS
    ANSSI-AD-014: DNS zones should accept only secure dynamic updates.

    .DESCRIPTION
    Reads the DNS zones stored in Active Directory (below CN=System of the domain naming context
    and in the application partitions, DNS ones included) and fails when a primary zone
    accepts nonsecure dynamic updates, which let anyone on the network add or replace records
    without authenticating. The zone of the domain and the _msdcs zones are level 1 (Critical);
    any other zone is level 3 (Medium). The most severe level found is reported.

    Maester does not collect the DNS zones, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity.

    The test is skipped when a read fails (a custom partition is read apart from the rest), when no
    zone is visible, when the domain controller lacks a standard DNS partition, or when a crossRef
    or a zone setting could not be read, when an object that hides its class may be a zone or a
    crossRef, or when List Object mode is on, unless a zone that accepts nonsecure updates is found
    anyway. Custom application partitions that the domain controller lacks are named in the result
    as not checked. Conflict copies, RootDNSServers and names that start with two dots are no
    zones: they are left out and counted. A zone that could not be read is named, up to 10.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dnszone_bad_prop.

    .EXAMPLE
    Test-MtAnssiAdDnsZoneInsecureUpdate

    Returns $true when no zone accepts nonsecure dynamic updates, $false when one does, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.014.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.014',
        Title = 'DNS zones should accept only secure dynamic updates',
        Product = 'ad',
        Feature = 'dns',
        Area = 'infrastructure',
        ResourceType = 'DnsZone',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1557',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDnsZoneInsecureUpdate'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $scope = Get-MtAnssiAdDnsZoneScope -State $adState
    $read = $scope.Reason ? $null : (Read-MtAnssiAdDnsZone -State $adState -Scope $scope)
    $reason = $scope.Reason ?? $read.Reason
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $rows = @(Get-MtAnssiAdDnsZoneFinding -Zone $read.Row -DnsRoot $scope.DnsRoot)
    $zones = @($rows | Where-Object { $_.Kind -eq 'Zone' })
    $primary = @($zones | Where-Object { $_.Type -eq 1 })
    $findings = @($primary | Where-Object { $_.AllowUpdate -eq 1 })
    $gap = Get-MtAnssiAdDnsZoneGap -Zone $zones -Unhosted $scope.Unhosted `
        -UnreadCrossRef $scope.UnreadCrossRef
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = "$gap$($read.Failure)$($listObject.Gap)".Trim()
    $left = Get-MtAnssiAdDnsZoneLeftOut -Zone $rows
    $note = "$left$($scope.Note)$($read.Note) $($listObject.Note)".Trim()
    Write-Verbose "Primary DNS zones: $($primary.Count), nonsecure updates: $($findings.Count)"

    if ($findings.Count -eq 0 -and $gap) {
        Add-MtTestResultDetail -SkippedCustomReason "$gap $note" -SkippedBecause Custom
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade 1, 3) -Result (
            "None of the $($primary.Count) primary DNS zones stored in Active Directory accepts " +
            'nonsecure dynamic updates. A zone that hides its class goes unnoticed outside the ' +
            "standard MicrosoftDNS containers, or when one of them hides its name. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings `
        -DomainText { $_.Partition } -Column ([ordered]@{
            'Zone'               = { $_.Name }
            'Distinguished name' = { $_.DistinguishedName }
            'Severity'           = { Get-MtAnssiAdSeverity -Grade $_.Level }
        })
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade @($findings.Level)) -Result (
        "$($findings.Count) of $($primary.Count) primary DNS zones accept nonsecure dynamic " +
        'updates. ' +
        "$gap $note".Trim() + "`n`n$table")
    return $false
}
