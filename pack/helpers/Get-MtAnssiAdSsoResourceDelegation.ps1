function Get-MtAnssiAdSsoResourceDelegation {
    <#
    .SYNOPSIS
    Finds the principals that may delegate to the account of Entra seamless single sign-on.

    .DESCRIPTION
    Reads msDS-AllowedToActOnBehalfOfOtherIdentity with Get-MtAnssiAdResourceDelegationPrincipal.
    An allowed principal is a finding. A descriptor that cannot be parsed, or whose deny entries
    cannot be settled, is not assessed. No value is no finding. Returns Finding and Unassessed,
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
    if (@($Value).Count -eq 0) { return $result }
    $rbcd = Get-MtAnssiAdResourceDelegationPrincipal -Value $Value
    if (@($rbcd.Principal).Count -gt 0) {
        $names = @($rbcd.Principal | ForEach-Object { Get-MtSafeMarkdown ([string]$_) })
        $result.Finding = @('resource-based delegation to the account is allowed for ' +
            ($names -join ', '))
    } elseif (-not $rbcd.Parsed -or $rbcd.Unsettled) {
        $result.Unassessed = @('msDS-AllowedToActOnBehalfOfOtherIdentity could not be read as ' +
            'a list of allowed accounts')
    }
    return $result
}
