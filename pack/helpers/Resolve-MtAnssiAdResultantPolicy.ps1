function Resolve-MtAnssiAdResultantPolicy {
    <#
    .SYNOPSIS
    Returns the password policy of one account from its msDS-ResultantPSO.

    .DESCRIPTION
    Returns the PSO named by msDS-ResultantPSO when Maester collected it, the domain policy
    when the account has no resultant PSO, and $null when the read did not return the account
    or its PSO is not among the collected PSOs (the identity may not read the PSOs).

    .PARAMETER Row
    The row the pack read for the account, or $null.

    .PARAMETER PsoByDn
    A hashtable from the distinguished name of each collected PSO to the PSO.

    .PARAMETER DomainPolicy
    The domain password policy, with Name, MinPwdLength and MaxPwdAge, or $null when the identity
    cannot read PSOs: an account without a resultant PSO is then unknown.

    .EXAMPLE
    Resolve-MtAnssiAdResultantPolicy -Row $row -PsoByDn $psoByDn -DomainPolicy $domainPolicy

    Returns the policy, or $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $Row,
        [Parameter(Mandatory)] [hashtable] $PsoByDn,
        [AllowNull()] [object] $DomainPolicy
    )

    if ($null -eq $Row) { return $null }
    $psoDn = [string]@($Row.Attribute['msDS-ResultantPSO'])[0]
    if (-not $psoDn) { return $DomainPolicy }
    return $PsoByDn[$psoDn]
}
