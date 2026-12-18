function Get-MtAnssiAdDuplicateDnsZoneGap {
    <#
    .SYNOPSIS
    Lists what the check of duplicated DNS zones could not compare.

    .DESCRIPTION
    Returns the sentences, empty when everything could be compared, about: the standard DNS
    partitions that the domain controller does not hold, the crossRef objects that were returned
    without their name or class (a partition may have been missed), the DNS objects with a
    distinguished name the pack cannot read, a read that failed in a custom partition, the case
    that no zone was found at all (objects that are not zones aside), and List Object mode that
    may hide a zone.

    .PARAMETER Scope
    The result of Get-MtAnssiAdDnsZoneScope.

    .PARAMETER Read
    The result of Read-MtAnssiAdDnsZone.

    .PARAMETER Result
    The result of Get-MtAnssiAdDuplicateDnsZone.

    .PARAMETER ListObjectGap
    The Gap of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Get-MtAnssiAdDuplicateDnsZoneGap -Scope $scope -Read $read -Result $result -ListObjectGap ''

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [object] $Scope,
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $Result,
        [AllowEmptyString()] [string] $ListObjectGap = ''
    )

    $gap = [System.Collections.Generic.List[string]]::new()
    if (@($Scope.Unhosted).Count -gt 0) {
        $gap.Add('The domain controller read does not hold these DNS partitions, whose zones ' +
            "were not compared: $(Get-MtSafeMarkdown (@($Scope.Unhosted) -join ', ')).")
    }
    if (@($Scope.UnreadCrossRef).Count -gt 0) {
        $gap.Add('These objects of CN=Partitions were returned without their nCName or their ' +
            'class, so a partition that holds DNS zones may have been missed: ' +
            "$(Get-MtSafeMarkdown (@($Scope.UnreadCrossRef) -join ', ')).")
    }
    if ($Result.Unparsed -gt 0) {
        $gap.Add("$($Result.Unparsed) DNS object(s) have a distinguished name the pack cannot " +
            'read, so they were not compared.')
    }
    if ($Result.Compared -eq 0 -and $Result.Unparsed -eq 0) {
        $gap.Add('No DNS zone stored in Active Directory was found: the identity may lack read ' +
            'access, or DNS may not be stored in Active Directory.')
    }
    return [string[]]@(@($gap) + @($Read.Failure.Trim(), $ListObjectGap.Trim()) |
            Where-Object { $_ })
}
