function Select-MtAnssiAdAdminCountGap {
    <#
    .SYNOPSIS
    Finds the accounts whose adminCount, as the pack read it, is not 1.

    .DESCRIPTION
    Joins each account to the row the pack read for it, by distinguished name without regard to
    case. Returns Finding (the accounts whose adminCount is not 1, each with an AdminCount
    property added) and Unassessed (the number of accounts the read did not return, or returned
    without adminCount: an attribute the identity cannot read is left out of the answer, so an
    unset value cannot be told from an unreadable one).

    .PARAMETER Account
    The accounts of Get-MtAnssiAdProtectedGroupMember.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with adminCount.

    .EXAMPLE
    Select-MtAnssiAdAdminCountGap -Account $members -Row $rows

    Returns Finding and Unassessed.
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
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $value = ''
        if ($null -ne $read) { $value = [string]@($read.Attribute['adminCount'])[0] }
        if (-not $value) {
            $unassessed++
        } elseif ($value -ne '1') {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName AdminCount -NotePropertyValue $value -PassThru))
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
