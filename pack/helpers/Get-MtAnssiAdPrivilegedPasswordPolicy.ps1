function Get-MtAnssiAdPrivilegedPasswordPolicy {
    <#
    .SYNOPSIS
    Finds the password policy that applies to each privileged user account and its weaknesses.

    .DESCRIPTION
    Joins each account to the row the pack read for it (msDS-ResultantPSO), by distinguished
    name without regard to case. An account with a resultant fine-grained password policy (PSO)
    gets that PSO, looked up among the PSOs Maester collected; an account without one gets the
    domain password policy, unless the identity cannot read PSOs (PsoReadable is false): its PSO
    is then unknown and it is not assessed. Returns ByDomain (the number of accounts judged by
    the domain policy), Finding (the accounts whose policy is weak, each with Policy
    and Weakness properties added) and Unassessed (the accounts the read did not return, whose
    PSO is not among the PSOs Maester collected, or whose policy values were not read).

    .PARAMETER Account
    The privileged user accounts.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with msDS-ResultantPSO.

    .PARAMETER Pso
    The PSOs, as collected for the FineGrainedPasswordPolicies category.

    .PARAMETER Domain
    The domain, as collected for the Domain category (MinPwdLength, MaxPwdAge).

    .PARAMETER PsoReadable
    Whether the identity can read PSOs, from Read-MtAnssiAdResultantPolicy.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedPasswordPolicy -Account $users -Row $read.Row -Pso $psos `
        -Domain $domain -PsoReadable $read.PsoReadable

    Returns Finding, Unassessed and ByDomain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Pso,
        [Parameter(Mandatory)] [object] $Domain,
        [Parameter(Mandatory)] [bool] $PsoReadable
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $psoByDn = @{}
    foreach ($item in $Pso) { $psoByDn[[string]$item.DistinguishedName] = $item }
    $domainPolicy = $null
    if ($PsoReadable) {
        $domainPolicy = [pscustomobject]@{
            Name = 'Domain password policy'; MinPwdLength = $Domain.MinPwdLength
            MaxPwdAge = $Domain.MaxPwdAge
        }
    }

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    $byDomain = 0
    foreach ($item in $Account) {
        $policy = Resolve-MtAnssiAdResultantPolicy -Row $rowByDn[[string]$item.DistinguishedName] `
            -PsoByDn $psoByDn -DomainPolicy $domainPolicy
        $weakness = $null
        if ($null -ne $policy) {
            $byDomain += [int][object]::ReferenceEquals($policy, $domainPolicy)
            $weakness = Get-MtAnssiAdPasswordPolicyWeakness -MinLength $policy.MinPwdLength `
                -MaxAge $policy.MaxPwdAge
        }
        if ($null -eq $weakness) {
            $unassessed++
        } elseif ($weakness.Weakness.Count -gt 0) {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName Policy -NotePropertyValue $policy.Name -PassThru |
                    Add-Member -NotePropertyName Weakness -NotePropertyValue $weakness.Weakness `
                        -PassThru))
        }
    }
    return [pscustomobject]@{
        Finding = $finding.ToArray(); Unassessed = $unassessed; ByDomain = $byDomain
    }
}
