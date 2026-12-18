function Test-MtAnssiAdPasswordNotRequiredFlag {
    <#
    .SYNOPSIS
    Says whether a userAccountControl value is an enabled account that may have no password.

    .DESCRIPTION
    True when PASSWD_NOTREQD (0x20) is set, ACCOUNTDISABLE (0x2) is clear, and the account is
    not an interdomain trust account (0x800), which Microsoft documents as exempt: it has the
    flag by default.

    .PARAMETER Flags
    The userAccountControl value as a number (ConvertTo-MtAnssiAdUserAccountControl).

    .EXAMPLE
    Test-MtAnssiAdPasswordNotRequiredFlag -Flags 544

    Returns $true: an enabled user with the flag.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [int] $Flags
    )

    $notRequired = 0x20
    $disabled = 0x2
    $trustAccount = 0x800
    return ($Flags -band $notRequired) -ne 0 -and ($Flags -band ($disabled + $trustAccount)) -eq 0
}
