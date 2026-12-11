function Select-MtAnssiAdSiloGap {
    <#
    .SYNOPSIS
    Splits privileged accounts by their authentication silo: a gap, none, or not assessed.

    .DESCRIPTION
    Joins each account to the row the pack read for it (msDS-AssignedAuthNPolicySilo), by
    distinguished name without regard to case, and judges it with Get-MtAnssiAdSiloGap. Returns
    Finding (the accounts with a gap, each with a Gap property added) and Unassessed.

    .PARAMETER Account
    The privileged accounts.

    .PARAMETER Silo
    The silos of ConvertTo-MtAnssiAdSilo.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with msDS-AssignedAuthNPolicySilo.

    .EXAMPLE
    Select-MtAnssiAdSiloGap -Account $accounts -Silo $silos -Row $rows

    Returns Finding and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Silo,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $gap = Get-MtAnssiAdSiloGap -Account $item -Silo $Silo `
            -Row $rowByDn[[string]$item.DistinguishedName]
        if ($null -eq $gap) {
            $unassessed++
        } elseif ($gap) {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName Gap -NotePropertyValue $gap -PassThru))
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
