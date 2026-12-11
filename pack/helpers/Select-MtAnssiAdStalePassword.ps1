function Select-MtAnssiAdStalePassword {
    <#
    .SYNOPSIS
    Splits accounts by the age of their password: older than the limit, newer, or not read.

    .DESCRIPTION
    Returns Finding (the accounts whose PasswordLastSet, as Maester collects it, is older than
    the limit) and Unassessed (the number of accounts without a date: Maester gives none when it
    could not read pwdLastSet or when pwdLastSet is 0, the password must then be changed at
    next logon, so its age is unknown).

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Before
    The limit: a password set before this date (UTC) is too old.

    .EXAMPLE
    Select-MtAnssiAdStalePassword -Account $accounts -Before ([datetime]::UtcNow.AddYears(-3))

    Returns the accounts whose password is older than 3 years, and the number not assessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [datetime] $Before
    )

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $set = $item.Item.PasswordLastSet
        if ($set -isnot [datetime]) {
            $unassessed++
        } elseif ($set.ToUniversalTime() -lt $Before) {
            $finding.Add($item)
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
