function Read-MtAnssiAdDnsZone {
    <#
    .SYNOPSIS
    Reads the DNS zones stored in Active Directory, or says why they were not read.

    .DESCRIPTION
    Reads each place with Search-MtAnssiAdDnsZone. When one of the standard places fails (the
    System container and the standard DNS partitions), nothing can be judged. A failure in a
    custom partition, or of the search for zones that hide their class, does not discard the zones
    found.

    Returns Row (the dnsZone objects, with name and dNSProperty, the objects that hide their class
    and may be zones, without any attribute, and Partition, the name of the custom partition that
    holds the zone, for those read from one), Failure (a markdown-safe text that names each
    place that could not be read, with the error; empty when there is none), Note (how many
    zones of known class were read, and as whom) and Reason (a sentence to skip the test with when
    the standard places were not read, $null otherwise).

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

    $result = [pscustomobject]@{ Row = @(); Failure = ''; Note = $null; Reason = $null }
    $context = Get-MtAnssiAdReadContext -State $State
    $zone = [System.Collections.Generic.List[object]]::new()
    foreach ($base in @($Scope.SearchBase) + @($Scope.CustomBase)) {
        $isCustom = $Scope.CustomBase -contains $base
        $subject = "The objects of CN=MicrosoftDNS,$(Get-MtSafeMarkdown $base)"
        try {
            $found = Search-MtAnssiAdDnsZone -SearchBase $base -Evidence $State.ProtocolEvidence
            $row = @($found.Row)
            $failure = $found.Failure
            if ($isCustom) { $row | Add-Member -NotePropertyName Partition $base -Force }
            $zone.AddRange([object[]]$row)
        } catch {
            if (-not $isCustom) {
                $result.Reason = (Format-MtAnssiAdReadFailure -Subject 'The DNS zones' `
                        -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) +
                $context.CredentialNote
                return $result
            }
            $subject = "The DNS zones of the partition $(Get-MtSafeMarkdown $base)"
            $failure = $_
        }
        if ($failure) {
            $text = Format-MtAnssiAdReadFailure -ErrorRecord $failure -Subject $subject `
                -SafeIdentity $context.SafeIdentity
            $result.Failure += $text.TrimEnd('.') + '. '
        }
    }
    $result.Row = $zone.ToArray()
    $known = @($zone | Where-Object { $_.Attribute.ContainsKey('objectClass') }).Count
    $result.Note = Format-MtAnssiAdReadNote -Subject "The DNS zones ($known)" -Context $context
    return $result
}
