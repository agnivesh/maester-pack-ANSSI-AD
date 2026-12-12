function Read-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones stored in Active Directory, or says why they were not read.

    .DESCRIPTION
    Reads the standard places (the System container and the standard DNS partitions) in one step
    with Read-MtAnssiAdObject: when one of them fails, nothing can be judged. Each custom
    partition is then read on its own, so that a failure there does not discard the zones found
    elsewhere.

    Returns Row (the dnsZone objects, with name and dNSProperty, and Partition, the name of the
    custom partition that holds the zone, for those read from one), Failure (a markdown-safe text
    that names each custom partition that could not be read, with the error; empty when there is
    none), Note (how many zones were read, and as whom) and Reason (a sentence to skip the test
    with when the standard places were not read, $null otherwise).

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Scope
    The scope returned by Get-MtAnssiAdDnsZoneScope.

    .EXAMPLE
    $read = Read-MtAnssiAdDnsZone -State $adState -Scope $scope

    Returns the zones in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Scope
    )

    $search = @{
        Filter = '(objectClass=dnsZone)'; Attribute = 'name'; BinaryAttribute = 'dNSProperty'
    }
    $result = [pscustomobject]@{ Row = @(); Failure = ''; Note = $null; Reason = $null }
    $standard = Read-MtAnssiAdObject -State $State -Subject 'DNS zones' `
        -SearchBase $Scope.SearchBase @search
    $result.Reason = $standard.Reason
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    $zone = [System.Collections.Generic.List[object]]::new()
    $zone.AddRange([object[]]@($standard.Row))
    foreach ($base in $Scope.CustomBase) {
        try {
            $row = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                    @search)
            $row | Add-Member -NotePropertyName 'Partition' -NotePropertyValue $base -Force
            $zone.AddRange([object[]]$row)
        } catch {
            $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -Subject "The DNS zones of the partition $(Get-MtSafeMarkdown $base)" `
                -SafeIdentity $context.SafeIdentity
            $result.Failure += $failure.TrimEnd('.') + '. '
        }
    }
    $result.Row = $zone.ToArray()
    $result.Note = Format-MtAnssiAdReadNote -Subject "The DNS zones ($($zone.Count))" `
        -Context $context
    return $result
}
