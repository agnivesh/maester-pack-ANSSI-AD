function Get-MtAnssiAdPublishedTemplateName {
    <#
    .SYNOPSIS
    Returns the distinguished names of the templates that a CA publishes.

    .DESCRIPTION
    A template is published when an enrollment service names it in certificateTemplates and it
    is where a CA looks for its templates (Test-MtAnssiAdTemplatePlace). Names are compared
    without regard to case.

    .PARAMETER Template
    The templates, with DistinguishedName and Name.

    .PARAMETER Publication
    The result of Get-MtAnssiAdTemplatePublication.

    .EXAMPLE
    Get-MtAnssiAdPublishedTemplateName -Template $judged -Publication $publication

    Returns the distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template,

        [Parameter(Mandatory)]
        [object] $Publication
    )

    foreach ($item in $Template) {
        $isInPlace = Test-MtAnssiAdTemplatePlace -DistinguishedName $item.DistinguishedName
        if ($isInPlace -and $Publication.Published.Contains([string]$item.Name)) {
            [string]$item.DistinguishedName
        }
    }
}
