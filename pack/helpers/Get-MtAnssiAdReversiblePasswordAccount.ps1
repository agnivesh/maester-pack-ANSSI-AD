function Get-MtAnssiAdReversiblePasswordAccount {
    <#
    .SYNOPSIS
    Finds the user and computer accounts that store their password with reversible encryption.

    .DESCRIPTION
    An account, enabled or disabled, is returned with Assessed true when its userAccountControl
    has the ENCRYPTED_TEXT_PWD_ALLOWED flag (0x80). An account whose userAccountControl was not
    read (missing, 0 or not a number: see ConvertTo-MtAnssiAdUserAccountControl), and a null
    entry, is returned with Assessed false: the caller reports it as not assessed. The enabled
    state is returned as read, and is $null when it was not read; it does not decide whether an
    account is returned.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdReversiblePasswordAccount -User $adState.Users -Computer $adState.Computers

    Returns one object per account found, with Type, Name, DistinguishedName, Enabled,
    PasswordLastSet, LastLogonDate and Assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $reversible = 0x80
    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            # $null when the flags were not read.
            $isReversible = $null
            if ($null -ne $item) {
                $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
                if ($null -ne $flags) { $isReversible = ($flags -band $reversible) -ne 0 }
            }
            if ($isReversible -eq $false) { continue }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    Enabled           = $item.Enabled
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $isReversible -eq $true
                })
        }
    }

    Write-Verbose "Accounts possibly with reversible password encryption: $($found.Count)"
    return $found.ToArray()
}
