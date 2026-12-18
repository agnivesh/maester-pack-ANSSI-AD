function Get-MtAnssiAdPasswordNotRequiredAccount {
    <#
    .SYNOPSIS
    Finds the enabled user and computer accounts that have the PASSWD_NOTREQD flag.

    .DESCRIPTION
    An account is returned with Assessed true when its userAccountControl has PASSWD_NOTREQD
    (0x20), is not disabled (ACCOUNTDISABLE, 0x2, is clear) and is not an interdomain trust
    account (0x800): Microsoft documents that trust accounts have the flag by default and are
    exempt. The enabled state comes from the same userAccountControl value, so it cannot be
    missing separately. An account whose userAccountControl was not read (missing, 0 or not a
    number: see ConvertTo-MtAnssiAdUserAccountControl), and a null entry, is returned with
    Assessed false: the caller reports it as not assessed.

    The Type of an account is User, Computer, or Domain controller when SERVER_TRUST_ACCOUNT
    (0x2000, a writable controller) or PARTIAL_SECRETS_ACCOUNT (0x4000000, a read-only one) is
    set. The accounts are read in plain loops: a directory can hold hundreds of
    thousands of accounts.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdPasswordNotRequiredAccount -User $adState.Users -Computer $adState.Computers

    Returns one object per account found, with Type, Name, DistinguishedName, PasswordLastSet,
    LastLogonDate and Assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $controller = 0x2000 + 0x4000000
    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            $flags = $null
            if ($null -ne $item) {
                $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
            }
            if ($null -ne $flags -and -not (Test-MtAnssiAdPasswordNotRequiredFlag -Flags $flags)) {
                continue
            }
            $kind = $type
            if (($flags -band $controller) -ne 0) { $kind = 'Domain controller' }
            $found.Add([PSCustomObject]@{
                    Type              = $kind
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $null -ne $flags
                })
        }
    }

    Write-Verbose "Accounts with PASSWD_NOTREQD or not assessed: $($found.Count)"
    return $found.ToArray()
}
