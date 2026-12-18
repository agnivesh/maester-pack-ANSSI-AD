function Get-MtAnssiAdUnselectedProblemTemplate {
    <#
    .SYNOPSIS
    Returns the templates with a problem that the selection of a kind left out.

    .DESCRIPTION
    A template whose owner, permissions or class were not read can hide the attributes that
    decide its kind, so that it looks of no kind and is not selected. Returns each profile with a
    Problem whose distinguished name is not among the selected ones (compared without regard to
    case), for the caller to count as not assessed.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .PARAMETER Selected
    The templates that the selection of the kind returned.

    .EXAMPLE
    Get-MtAnssiAdUnselectedProblemTemplate -TemplateProfile $profiles -Selected $selected

    Returns the profiles to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Selected
    )

    $selectedDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Selected | ForEach-Object { [string]$_.DistinguishedName }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $TemplateProfile | Where-Object {
        $_.Problem -and -not $selectedDn.Contains([string]$_.DistinguishedName) }
}
