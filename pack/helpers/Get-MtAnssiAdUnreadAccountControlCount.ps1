function Get-MtAnssiAdUnreadAccountControlCount {
    <#
    .SYNOPSIS
    Counts the accounts whose userAccountControl value was not read.

    .DESCRIPTION
    An account counts when ConvertTo-MtAnssiAdUserAccountControl returns nothing for its value: the
    value is missing, 0 or not a number. Its flags can be neither confirmed nor ruled out, so a test
    reports it as not assessed. Null entries are not accounts and are not counted. The accounts are
    read in one plain loop: directories can hold hundreds of thousands of computers.

    .PARAMETER Account
    The user or computer accounts, as collected.

    .EXAMPLE
    Get-MtAnssiAdUnreadAccountControlCount -Account $adState.Computers

    Returns 0 when every computer account has a userAccountControl value.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Account
    )

    $count = 0
    foreach ($item in $Account) {
        if ($null -ne $item -and
            $null -eq (ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl)) {
            $count++
        }
    }
    return $count
}
