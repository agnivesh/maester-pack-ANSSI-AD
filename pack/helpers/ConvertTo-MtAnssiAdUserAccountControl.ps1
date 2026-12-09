function ConvertTo-MtAnssiAdUserAccountControl {
    <#
    .SYNOPSIS
    Converts a collected userAccountControl value to a number, or nothing when it was not read.

    .DESCRIPTION
    Every user and computer account has exactly one account type flag in userAccountControl, such
    as WORKSTATION_TRUST_ACCOUNT or SERVER_TRUST_ACCOUNT, so a real value is never 0. The collector
    converts a value it could not read to 0, so 0 means the value is unknown. This returns the
    value as a number, or nothing when it is missing, 0, negative or not a single number. A caller
    must then treat the account as not assessed instead of reading its flags as cleared.

    .PARAMETER Value
    The UserAccountControl value of a collected account.

    .EXAMPLE
    ConvertTo-MtAnssiAdUserAccountControl -Value $computer.UserAccountControl

    Returns 532480 for a typical writable domain controller, and nothing for 0 or $null.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $number = 0
    if (-not [int]::TryParse([string]$Value, [ref]$number) -or $number -le 0) {
        return $null
    }
    return $number
}
