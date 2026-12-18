function Get-MtAnssiAdKeyCredentialMissing {
    <#
    .SYNOPSIS
    Names the first entry that a key credential must hold and does not.

    .DESCRIPTION
    MS-ADTS 2.2.20.6: "All keys MUST contain KeyID, KeyMaterial, and KeyUsage entries." Returns
    the name of the first of them that the entries lack, or an empty string when all are there.

    .PARAMETER Field
    The Field of Read-MtAnssiAdKeyCredentialEntry.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialMissing -Field $entry.Field
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Field
    )

    foreach ($required in @(@(1, 'KeyID'), @(3, 'KeyMaterial'), @(4, 'KeyUsage'))) {
        if (-not $Field.ContainsKey($required[0])) { return $required[1] }
    }
    return ''
}
