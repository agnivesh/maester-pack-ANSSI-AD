function Select-MtAnssiAdRecentLogon {
    <#
    .SYNOPSIS
    Splits accounts by the age of their lastLogonTimestamp.

    .DESCRIPTION
    Returns Recent (the accounts whose LastLogonDate is later than the cutoff, a date in the
    future included), Unset (the accounts without a LastLogonDate) and Readable. Readable is true
    when any of the users shows a LastLogonDate: only then is an empty one known to be not set,
    and not unreadable.

    .PARAMETER Account
    The accounts to judge.

    .PARAMETER User
    Every collected user, which shows whether the attribute can be read.

    .PARAMETER Cutoff
    The accounts that logged on after this date are recent.

    .EXAMPLE
    Select-MtAnssiAdRecentLogon -Account $accounts -User $users -Cutoff $cutoff

    Returns the recent accounts, the accounts without a date, and whether the date is readable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $User,
        [Parameter(Mandatory)] [datetime] $Cutoff
    )

    return [pscustomobject]@{
        Recent   = @($Account | Where-Object { $_.LastLogonDate -gt $Cutoff })
        Unset    = @($Account | Where-Object { $null -eq $_.LastLogonDate })
        Readable = @($User | Where-Object { $null -ne $_.LastLogonDate }).Count -gt 0
    }
}
