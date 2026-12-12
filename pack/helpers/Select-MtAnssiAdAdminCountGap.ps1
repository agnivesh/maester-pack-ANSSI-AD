function Select-MtAnssiAdAdminCountGap {
    <#
    .SYNOPSIS
    Finds the accounts whose adminCount, as the pack read it, is not 1.

    .DESCRIPTION
    Joins each account to the row the pack read for it, by distinguished name without regard to
    case. Active Directory leaves out an attribute the identity cannot read, so an unset value
    looks like an unreadable one: an account returned without adminCount is reported as 'not set'
    only when the same read returned adminCount for another account.

    Returns Finding (the accounts whose adminCount is not 1, each with an AdminCount property
    added), Unassessed (the accounts the read did not return, or returned without adminCount while
    it returned it for none) and Inferred (the number of findings reported as 'not set').

    .PARAMETER Account
    The accounts of Get-MtAnssiAdProtectedGroupMember.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with adminCount.

    .EXAMPLE
    Select-MtAnssiAdAdminCountGap -Account $members -Row $rows

    Returns Finding, Unassessed and Inferred.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $readable = @($Row | Where-Object { @($_.Attribute['adminCount'])[0] }).Count -gt 0
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Account) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $value = [string]@($read.Attribute.adminCount)[0]
        if (-not $value -and $readable -and $null -ne $read) { $value = 'not set' }
        if (-not $value) {
            $unassessed.Add($item)
        } elseif ($value -ne '1') {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName AdminCount -NotePropertyValue $value -PassThru))
        }
    }
    return [pscustomobject]@{
        Finding    = $finding.ToArray()
        Unassessed = $unassessed.ToArray()
        Inferred   = @($finding | Where-Object { $_.AdminCount -eq 'not set' }).Count
    }
}
