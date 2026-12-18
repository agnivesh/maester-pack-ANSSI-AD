function Get-MtAnssiAdUnlinkedPolicyNote {
    <#
    .SYNOPSIS
    Names the issuance policies of published templates that have no OID object.

    .DESCRIPTION
    A policy OID without an OID object in the container cannot be linked to a group, which is
    what a domain controller does too (2.5.29.32.0, "any policy", and the policies of another CA
    are such cases). The note names up to three of them, each with its template, and the number
    of the others, so that it stays short. Only templates that a CA publishes count. Returns an
    empty string when there is none.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .PARAMETER Known
    The Known set of Get-MtAnssiAdOidGroupLink.

    .PARAMETER Publication
    The result of Get-MtAnssiAdTemplatePublication.

    .EXAMPLE
    Get-MtAnssiAdUnlinkedPolicyNote -TemplateProfile $profiles -Known $link.Known `
        -Publication $publication

    Returns the note.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $Known,

        [Parameter(Mandatory)]
        [object] $Publication
    )

    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $TemplateProfile) {
        $isInPlace = Test-MtAnssiAdTemplatePlace -DistinguishedName $item.DistinguishedName
        if (-not ($isInPlace -and $Publication.Published.Contains([string]$item.Name))) {
            continue
        }
        foreach ($oid in $item.Policy) {
            if (-not $Known.Contains([string]$oid)) {
                $template = Get-MtSafeMarkdown ([string]$item.Name)
                $found.Add("$(Get-MtSafeMarkdown $oid) ($template)")
            }
        }
    }
    if ($found.Count -eq 0) { return '' }
    $shown = @($found | Select-Object -First 3) -join ', '
    $more = if ($found.Count -gt 3) { " and $($found.Count - 3) more" } else { '' }
    return " $($found.Count) issuance policies of published templates have no OID object and " +
    "are taken as not linked: $shown$more."
}
