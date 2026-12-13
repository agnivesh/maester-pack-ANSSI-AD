function Select-MtAnssiAdAccountFlag {
    <#
    .SYNOPSIS
    Splits privileged accounts by a userAccountControl flag: set, clear, or not read.

    .DESCRIPTION
    Reads the userAccountControl of each account as Maester collects it, through
    ConvertTo-MtAnssiAdUserAccountControl (a missing, 0 or negative value is not read). Returns
    Finding (the accounts that have the flag) and Unassessed (the number of accounts whose
    userAccountControl was not read).

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Flag
    The flag to look for, such as 0x10000 (DONT_EXPIRE_PASSWORD).

    .EXAMPLE
    Select-MtAnssiAdAccountFlag -Account $privileged.Account -Flag 0x10000

    Returns the accounts with a password that never expires, and the number not assessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [int] $Flag
    )

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $value = ConvertTo-MtAnssiAdUserAccountControl -Value $item.Item.UserAccountControl
        if ($null -eq $value) {
            $unassessed++
        } elseif (($value -band $Flag) -ne 0) {
            $finding.Add($item)
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
