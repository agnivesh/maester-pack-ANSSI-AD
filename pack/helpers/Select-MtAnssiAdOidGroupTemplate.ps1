function Select-MtAnssiAdOidGroupTemplate {
    <#
    .SYNOPSIS
    Selects the templates whose certificates give the rights of a group (ESC13).

    .DESCRIPTION
    Keeps a template when one of its issuance policies (msPKI-Certificate-Policy) is linked to a
    group (Get-MtAnssiAdOidGroupLink) and its certificates can be used to log on: its usage is
    empty, or holds Client Authentication, PKINIT Client Authentication, Smart Card Logon, Any
    Purpose or Any Application Policy, as ANSSI-AD-003 judges it. GroupDn names the groups the
    template gives.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .PARAMETER Link
    The Group table of Get-MtAnssiAdOidGroupLink.

    .EXAMPLE
    Select-MtAnssiAdOidGroupTemplate -TemplateProfile $profiles -Link $link.Group

    Returns the profiles to judge, with GroupDn and Unread (always $false) added.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile,

        [Parameter(Mandatory)]
        [hashtable] $Link
    )

    $logon = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2') +
    (Get-MtAnssiAdAnyPurposeOid)
    foreach ($item in $TemplateProfile) {
        $canLogOn = $item.Usage.Count -eq 0 -or @($item.Usage | Where-Object {
                $logon -contains $_ }).Count -gt 0
        $linked = @($item.Policy | Where-Object { $Link.ContainsKey($_) } |
                ForEach-Object { $Link[$_] } | Select-Object -Unique)
        if (-not $canLogOn -or $linked.Count -eq 0) { continue }
        $item | Add-Member -NotePropertyName GroupDn -NotePropertyValue $linked
        $item | Add-Member -NotePropertyName Unread -NotePropertyValue $false -PassThru
    }
}
