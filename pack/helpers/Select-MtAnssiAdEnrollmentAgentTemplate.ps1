function Select-MtAnssiAdEnrollmentAgentTemplate {
    <#
    .SYNOPSIS
    Selects the templates that give a certificate request agent certificate (ESC3).

    .DESCRIPTION
    Keeps a template when its usage holds Certificate Request Agent (1.3.6.1.4.1.311.20.2.1).
    A template with an empty usage is not kept: its certificates are for any purpose, which
    Select-MtAnssiAdAnyPurposeTemplate reports.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .EXAMPLE
    Select-MtAnssiAdEnrollmentAgentTemplate -TemplateProfile $profiles

    Returns the profiles to judge, with Unread added (always $false: nothing else is needed).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile
    )

    foreach ($item in $TemplateProfile) {
        if ($item.Usage -notcontains '1.3.6.1.4.1.311.20.2.1') { continue }
        $item | Add-Member -NotePropertyName Unread -NotePropertyValue $false -PassThru
    }
}
