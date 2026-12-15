function Get-MtAnssiAdResourceDelegationPrincipal {
    <#
    .SYNOPSIS
    Parses msDS-AllowedToActOnBehalfOfOtherIdentity bytes and resolves allowed principals.

    .DESCRIPTION
    Decodes the binary security descriptor with Get-MtAnssiAdSecurityDescriptorAce, extracts
    effective allowed trustee SIDs with Get-MtAnssiAdDelegationAllowedSid, and maps each SID
    through the TrusteeName lookup (falling back to the raw SID string). Returns Parsed = $false
    when the descriptor bytes are missing or cannot be parsed.

    .PARAMETER Value
    The raw attribute value collection from msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER TrusteeName
    A hashtable from SID to display name, as returned by Get-MtAnssiAdTrusteeName.

    .EXAMPLE
    Get-MtAnssiAdResourceDelegationPrincipal -Value $bytes -TrusteeName $names

    Returns an object with Parsed and Principal.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [object] $Value,

        [hashtable] $TrusteeName = @{}
    )

    $bytes = $Value
    if ($Value -isnot [byte[]]) { $bytes = @($Value)[0] }
    if ($null -eq $bytes -or $bytes -isnot [byte[]] -or $bytes.Length -eq 0) {
        return [pscustomobject]@{ Parsed = $false; Principal = @() }
    }
    try {
        $aces = @(Get-MtAnssiAdSecurityDescriptorAce -Descriptor $bytes)
    } catch {
        return [pscustomobject]@{ Parsed = $false; Principal = @() }
    }

    $resolved = foreach ($sid in (Get-MtAnssiAdDelegationAllowedSid -Ace $aces)) {
        $label = $TrusteeName[$sid]
        if ($label) { $label } else { $sid }
    }
    return [pscustomobject]@{ Parsed = $true; Principal = @($resolved) }
}
