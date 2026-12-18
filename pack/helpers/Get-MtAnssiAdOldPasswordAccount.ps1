function Get-MtAnssiAdOldPasswordAccount {
    <#
    .SYNOPSIS
    Finds the user and computer accounts whose password is older than a limit.

    .DESCRIPTION
    An account, enabled or disabled, is returned with Assessed true when its PasswordLastSet is
    before the limit. An account without a password date is returned with Assessed false: Maester
    gives no date when it could not read pwdLastSet or when pwdLastSet is 0 (the password must be
    changed at next logon), so the age of its password is unknown. A null entry is returned the
    same way. The enabled state is returned as read, and is $null when it was not read; it does
    not decide whether an account is returned.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Before
    The limit: a password set before this date (UTC) is too old.

    .EXAMPLE
    Get-MtAnssiAdOldPasswordAccount -User $adState.Users -Computer $adState.Computers `
        -Before ([datetime]::UtcNow.AddYears(-3))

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
        [object[]] $Computer,

        [Parameter(Mandatory)]
        [datetime] $Before
    )

    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            $set = $null
            if ($null -ne $item) { $set = $item.PasswordLastSet }
            $assessed = $set -is [datetime]
            if ($assessed -and $set.ToUniversalTime() -ge $Before) { continue }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    Enabled           = $item.Enabled
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $assessed
                })
        }
    }

    Write-Verbose "Accounts with an old or unknown password date: $($found.Count)"
    return $found.ToArray()
}
