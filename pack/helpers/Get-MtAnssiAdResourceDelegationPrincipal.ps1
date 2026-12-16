function Get-MtAnssiAdResourceDelegationPrincipal {
    <#
    .SYNOPSIS
    Parses msDS-AllowedToActOnBehalfOfOtherIdentity bytes and resolves allowed principals.

    .DESCRIPTION
    Decodes the binary security descriptor with Get-MtAnssiAdSecurityDescriptorAce, extracts
    effective allowed trustee SIDs with Get-MtAnssiAdDelegationAllowedSid, and maps each SID
    through the TrusteeName lookup (falling back to the raw SID string). Returns Parsed = $false
    when the descriptor bytes are missing or cannot be parsed, and Unsettled = $true when an
    earlier Deny entry may cancel an Allow entry through a group the trustee belongs to, which
    the ordered check cannot settle (Get-MtAnssiAdDelegationAllowedSid).

    .PARAMETER Value
    The raw attribute value collection from msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER TrusteeName
    A hashtable from SID to display name, as returned by Get-MtAnssiAdTrusteeName.

    .EXAMPLE
    Get-MtAnssiAdResourceDelegationPrincipal -Value $bytes -TrusteeName $names

    Returns an object with Parsed, Principal and Unsettled.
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
    if ($bytes -isnot [byte[]] -or $bytes.Length -eq 0) {
        return [pscustomobject]@{ Parsed = $false; Principal = @(); Unsettled = $false }
    }
    try {
        $aces = @(Get-MtAnssiAdSecurityDescriptorAce -Descriptor $bytes)
    } catch {
        return [pscustomobject]@{ Parsed = $false; Principal = @(); Unsettled = $false }
    }

    $allowed = Get-MtAnssiAdDelegationAllowedSid -Ace $aces
    $sids = @($allowed.Sid)
    $resolved = foreach ($sid in $sids) {
        $label = $TrusteeName[$sid]
        if ($label) { $label } else { $sid }
    }
    $parsed = (($sids.Count -gt 0) -or ($aces.Type -notcontains 'Other')) -and
    -not $allowed.Unsettled
    return [pscustomobject]@{
        Parsed    = $parsed
        Principal = @($resolved)
        Unsettled = [bool]$allowed.Unsettled
    }
}
