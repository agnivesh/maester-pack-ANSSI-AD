function Get-MtAnssiAdVerdictGap {
    <#
    .SYNOPSIS
    Returns the sentences that keep a check of permissions from passing.

    .DESCRIPTION
    One sentence for the rights that may be legitimate, one for the objects that were not
    assessed, one when there is no object although the check needs one, and those of the caller.

    .PARAMETER Possible
    The number of rights that may be legitimate.

    .PARAMETER Object
    The objects of the check, with DistinguishedName and Problem.

    .PARAMETER Gap
    The sentences of the caller, escaped for markdown.

    .PARAMETER Scope
    What the objects are, in the plural.

    .PARAMETER AllowNone
    The domain may have no such object.

    .EXAMPLE
    Get-MtAnssiAdVerdictGap -Possible 0 -Object $objects -Scope 'schema objects'

    Returns nothing when every object was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [int] $Possible,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Gap = @(),
        [Parameter(Mandatory)] [string] $Scope,
        [switch] $AllowNone
    )

    @(
        if ($Possible -gt 0) {
            "$Possible rights are held by principals that are not known to be privileged but may " +
            'be legitimate; the last table gives the reason for each.'
        }
        Format-MtAnssiAdUnreadObjectNote -Object $Object -Scope $Scope
        if ($Object.Count -eq 0 -and -not $AllowNone) {
            "No $Scope were found by the identity that read."
        }
        $Gap
    ) | Where-Object { $_ }
}
