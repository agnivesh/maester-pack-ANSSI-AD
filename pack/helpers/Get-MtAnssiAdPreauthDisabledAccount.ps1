function Get-MtAnssiAdPreauthDisabledAccount {
    <#
    .SYNOPSIS
    Finds the user and computer accounts that do not require Kerberos preauthentication.

    .DESCRIPTION
    An account, enabled or disabled, is returned with Assessed true when it has the
    DONT_REQ_PREAUTH flag (0x400000): a user by its DoesNotRequirePreAuth value, a computer by its
    userAccountControl value. An account whose flag was not read, and a null entry, is returned
    with Assessed false: the caller reports it as not assessed. The enabled state is returned as
    read, and is $null when it was not read; it does not decide whether an account is returned.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdPreauthDisabledAccount -User $adState.Users -Computer $adState.Computers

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

    $dontRequirePreauth = 0x400000
    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            # $null when the flag was not read.
            $preauthOff = $null
            if ($null -ne $item -and $type -eq 'User') {
                $preauthOff = $item.DoesNotRequirePreAuth
            }
            elseif ($null -ne $item) {
                $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
                if ($null -ne $flags) { $preauthOff = ($flags -band $dontRequirePreauth) -ne 0 }
            }
            if ($preauthOff -eq $false) { continue }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    Enabled           = $item.Enabled
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $preauthOff -eq $true
                })
        }
    }

    Write-Verbose "Accounts possibly without Kerberos preauthentication: $($found.Count)"
    return $found.ToArray()
}
