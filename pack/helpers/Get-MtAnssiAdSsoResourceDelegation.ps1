function Get-MtAnssiAdSsoResourceDelegation {
    <#
    .SYNOPSIS
    Finds the principals that may delegate to the account of Entra seamless single sign-on.

    .DESCRIPTION
    Reads msDS-AllowedToActOnBehalfOfOtherIdentity with Get-MtAnssiAdResourceDelegationPrincipal.
    An allowed principal is a finding. A descriptor that cannot be parsed, or whose deny entries
    cannot be settled, is not assessed. No value (the directory returns no key for an attribute
    that is not set) is no finding. Returns Finding and Unassessed,
    lists of sentences.

    .PARAMETER Value
    The values of msDS-AllowedToActOnBehalfOfOtherIdentity of the account, as bytes.

    .EXAMPLE
    Get-MtAnssiAdSsoResourceDelegation -Value $values
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object] $Value
    )

    $result = [pscustomobject]@{ Finding = @(); Unassessed = @() }
    $present = @($Value | Where-Object { $null -ne $_ -and @($_).Count -gt 0 })
    if ($present.Count -eq 0) { return $result }
    $rbcd = Get-MtAnssiAdResourceDelegationPrincipal -Value $present
    if (@($rbcd.Principal).Count -gt 0) {
        $result.Finding = @('resource-based delegation to the account is allowed for ' +
            (@($rbcd.Principal) -join ', '))
    } elseif (-not $rbcd.Parsed -or $rbcd.Unsettled) {
        $result.Unassessed = @('msDS-AllowedToActOnBehalfOfOtherIdentity could not be read as ' +
            'a list of allowed accounts')
    }
    return $result
}
