function Select-MtAnssiAdVersionOneTemplate {
    <#
    .SYNOPSIS
    Selects the version 1 templates that let the requester name the certificate (ESC15).

    .DESCRIPTION
    Keeps a template of schema version 1 when the requester supplies the subject or the
    alternative name (msPKI-Certificate-Name-Flag 0x1 or 0x10000). Left out are the templates that
    other checks report for the same rights: those whose certificate can be used to log on, or has
    no usage (ANSSI-AD-003), and those for enrollment agents (check 105).

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .EXAMPLE
    Select-MtAnssiAdVersionOneTemplate -TemplateProfile $profiles

    Returns the profiles to judge, with Unread added: the name flags were not returned.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile
    )

    $reported = @(Get-MtAnssiAdLogonUsageOid) + '1.3.6.1.4.1.311.20.2.1'
    foreach ($item in $TemplateProfile) {
        if ($item.SchemaVersion -ne 1 -or $item.Usage.Count -eq 0) { continue }
        if (@($item.Usage | Where-Object { $reported -contains $_ }).Count -gt 0) { continue }
        if ($item.IsNameFlagRead -and ($item.NameFlag -band 0x10001) -eq 0) { continue }
        $item | Add-Member -NotePropertyName Unread -NotePropertyValue (-not $item.IsNameFlagRead) `
            -PassThru
    }
}
