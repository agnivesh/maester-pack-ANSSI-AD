function Format-MtAnssiAdUncheckedPartition {
    <#
    .SYNOPSIS
    Names the partitions that were not searched for DNS zones because the domain controller read
    does not hold them.

    .DESCRIPTION
    Returns a markdown-safe text for the result, empty when there is no such partition. A
    partition whose type was not returned may lie outside the forest, so it is not called an
    application partition.

    .PARAMETER Custom
    The custom application partitions that the domain controller does not hold.

    .PARAMETER Untyped
    The partitions that it does not hold and whose crossRef was returned without systemFlags.

    .EXAMPLE
    Format-MtAnssiAdUncheckedPartition -Custom 'DC=CustomDns,DC=contoso,DC=com' -Untyped @()

    Returns 'These custom application partitions, ... DC=CustomDns,DC=contoso,DC=com. '.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Custom,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Untyped
    )

    $note = ''
    if ($Custom.Count -gt 0) {
        $note += 'These custom application partitions, which the domain controller read does not ' +
        "hold, were not checked for DNS zones: $(Get-MtSafeMarkdown ($Custom -join ', ')). "
    }
    if ($Untyped.Count -gt 0) {
        $note += 'These partitions, whose type was not returned (crossRef without systemFlags) ' +
        'and which the domain controller read does not hold, were not checked for DNS zones: ' +
        "$(Get-MtSafeMarkdown ($Untyped -join ', ')). "
    }
    return $note
}
