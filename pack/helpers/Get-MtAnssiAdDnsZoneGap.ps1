function Get-MtAnssiAdDnsZoneGap {
    <#
    .SYNOPSIS
    Says which DNS zones the check of dynamic updates could not assess, or nothing.

    .DESCRIPTION
    Returns a markdown-safe text, empty when every zone could be assessed, that names:

    - the standard DNS partitions that the domain controller does not hold
      (Get-MtAnssiAdDnsZoneScope), whose zones the pack cannot read there;
    - the objects of CN=Partitions returned without their nCName or their class: the partition
      that each may stand for is unknown;
    - the number of zones whose type was not read, among them the objects that hide their class,
      and of primary zones whose dynamic update setting is not 0, 1 or 2, for example because it
      was not read; zones of other types are not judged, so their update setting does not matter;
    - that no zone was found at all: the identity may lack read access, or DNS may not be stored
      in Active Directory.

    .PARAMETER Zone
    The zones returned by Get-MtAnssiAdDnsZoneFinding.

    .PARAMETER Unhosted
    The standard DNS partitions that the domain controller does not hold.

    .PARAMETER UnreadCrossRef
    The distinguished names of the crossRef objects that could not be read, and of the objects of
    CN=Partitions that hide their class.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneGap -Zone $zones -Unhosted $scope.Unhosted

    Returns '' when every zone could be assessed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Zone,

        [AllowEmptyCollection()]
        [string[]] $Unhosted = @(),

        [AllowEmptyCollection()]
        [string[]] $UnreadCrossRef = @()
    )

    $gap = ''
    if ($Unhosted.Count -gt 0) {
        $gap += 'The domain controller read does not hold these DNS partitions, whose zones ' +
        "were not assessed: $(Get-MtSafeMarkdown ($Unhosted -join ', ')). "
    }
    if ($UnreadCrossRef.Count -gt 0) {
        $gap += 'These objects of CN=Partitions were returned without their nCName or their ' +
        'class, so a partition that holds DNS zones may have been missed: ' +
        "$(Get-MtSafeMarkdown ($UnreadCrossRef -join ', ')). "
    }
    $unread = @($Zone | Where-Object {
            $null -eq $_.Type -or ($_.Type -eq 1 -and $_.AllowUpdate -notin 0, 1, 2)
        })
    if ($unread.Count -gt 0) {
        $gap += 'DNS zones whose class, type or dynamic update setting could not be read were ' +
        "not assessed: $($unread.Count). "
    }
    if ($Zone.Count -eq 0) {
        $gap += 'No DNS zone stored in Active Directory was found: the identity may lack read ' +
        'access, or DNS may not be stored in Active Directory. '
    }
    return $gap
}
