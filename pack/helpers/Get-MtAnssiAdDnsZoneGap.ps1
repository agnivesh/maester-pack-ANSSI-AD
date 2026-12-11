function Get-MtAnssiAdDnsZoneGap {
    <#
    .SYNOPSIS
    Says which DNS zones the check of dynamic updates could not assess, or nothing.

    .DESCRIPTION
    Returns a markdown-safe text, empty when every zone could be assessed, that names:

    - the DNS partitions the domain controller does not hold (Get-MtAnssiAdDnsZoneScope), whose
      zones the pack cannot read there;
    - the number of zones whose dynamic update setting is not 0, 1 or 2, for example because the
      setting was not read;
    - that no zone was found at all: the identity may lack read access, or DNS may not be stored
      in Active Directory.

    .PARAMETER Zone
    The zones returned by Get-MtAnssiAdDnsZoneFinding.

    .PARAMETER Unhosted
    The DNS partitions the domain controller does not hold.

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
        [string[]] $Unhosted = @()
    )

    $gap = ''
    if ($Unhosted.Count -gt 0) {
        $gap += 'The domain controller read does not hold these DNS partitions, whose zones were ' +
        "not assessed: $(Get-MtSafeMarkdown ($Unhosted -join ', ')). "
    }
    $unread = @($Zone | Where-Object { $_.AllowUpdate -notin 0, 1, 2 })
    if ($unread.Count -gt 0) {
        $gap += 'DNS zones whose dynamic update setting could not be read were not assessed: ' +
        "$($unread.Count). "
    }
    if ($Zone.Count -eq 0) {
        $gap += 'No DNS zone stored in Active Directory was found: the identity may lack read ' +
        'access, or DNS may not be stored in Active Directory. '
    }
    return $gap
}
