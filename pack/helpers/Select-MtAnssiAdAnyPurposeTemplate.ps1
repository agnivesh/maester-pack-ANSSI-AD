function Select-MtAnssiAdAnyPurposeTemplate {
    <#
    .SYNOPSIS
    Selects the templates whose certificates can be used for any purpose (ESC2).

    .DESCRIPTION
    Keeps a template when its usage is empty (no limit, as for a subordinate CA certificate) or
    holds Any Purpose or Any Application Policy (Get-MtAnssiAdAnyPurposeOid), and the requester
    does not name the certificate. When the requester does (subject 0x1 or alternative name
    0x10000), ANSSI-AD-003 reports the template,
    since such a certificate can always be used to log on, and it is left out here. A template
    whose name flags were not returned is kept with Unread set: it may be one that 003 reports.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .EXAMPLE
    Select-MtAnssiAdAnyPurposeTemplate -TemplateProfile $profiles

    Returns the profiles to judge, with Unread added.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile
    )

    $anyPurpose = Get-MtAnssiAdAnyPurposeOid
    foreach ($item in $TemplateProfile) {
        $isAny = $item.Usage.Count -eq 0 -or @($item.Usage | Where-Object {
                $anyPurpose -contains $_ }).Count -gt 0
        if (-not $isAny) { continue }
        if ($item.IsNameFlagRead -and ($item.NameFlag -band 0x10001) -ne 0) { continue }
        $item | Add-Member -NotePropertyName Unread -NotePropertyValue (-not $item.IsNameFlagRead) `
            -PassThru
    }
}
