function Get-MtAnssiAdSsoDelegationFinding {
    <#
    .SYNOPSIS
    Finds delegation set on, or to, the account of Entra seamless single sign-on.

    .DESCRIPTION
    Microsoft says Kerberos delegation on the account must be disabled and no other account may
    have delegation permissions on it. A finding is TRUSTED_FOR_DELEGATION (0x80000),
    TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000), a value in msDS-AllowedToDelegateTo, or an
    allowed principal in msDS-AllowedToActOnBehalfOfOtherIdentity. A userAccountControl that was
    not read, and a descriptor that cannot be parsed or whose deny entries cannot be settled,
    are not assessed. Returns Finding and Unassessed, lists of sentences.

    .PARAMETER Attribute
    The attribute table of a row of Read-MtAnssiAdSsoAccount.

    .EXAMPLE
    Get-MtAnssiAdSsoDelegationFinding -Attribute $row.Attribute
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Attribute
    )

    $finding = [System.Collections.Generic.List[string]]::new()
    $unassessed = [System.Collections.Generic.List[string]]::new()
    $flags = ConvertTo-MtAnssiAdUserAccountControl -Value @($Attribute['userAccountControl'])[0]
    if ($null -eq $flags) {
        $unassessed.Add('userAccountControl was not read')
    } else {
        if (($flags -band 0x80000) -ne 0) {
            $finding.Add('unconstrained delegation is on (TRUSTED_FOR_DELEGATION)')
        }
        if (($flags -band 0x1000000) -ne 0) {
            $finding.Add('constrained delegation with protocol transition is on ' +
                '(TRUSTED_TO_AUTH_FOR_DELEGATION)')
        }
    }
    $target = @($Attribute['msDS-AllowedToDelegateTo'] | Where-Object { $_ })
    if ($target.Count -gt 0) {
        $shown = ($target | ForEach-Object { Get-MtSafeMarkdown ([string]$_) }) -join ', '
        $finding.Add("msDS-AllowedToDelegateTo lists $shown")
    }
    $resource = Get-MtAnssiAdSsoResourceDelegation `
        -Value $Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity']
    $finding.AddRange([string[]]@($resource.Finding))
    $unassessed.AddRange([string[]]@($resource.Unassessed))
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed.ToArray() }
}
