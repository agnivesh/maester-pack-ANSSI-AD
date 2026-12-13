function Format-MtAnssiAdKrbtgtGap {
    <#
    .SYNOPSIS
    Writes the sentences of ANSSI-AD-069 about what it could not judge.

    .DESCRIPTION
    Names the number of accounts whose link comes from an account with unread flags, and the
    number of users whose account name was not read. Each sentence appears only when its number
    is above 0; the result is empty when both are 0.

    .PARAMETER Account
    The krbtgt_ accounts of Read-MtAnssiAdRodcKrbtgt.

    .PARAMETER UnreadUser
    The number of users whose account name was not read.

    .PARAMETER UserCount
    The number of users.

    .EXAMPLE
    Format-MtAnssiAdKrbtgtGap -Account $accounts -UnreadUser 1 -UserCount 20

    Returns '1 of 20 user accounts could not be assessed: their account name was not read.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [int] $UnreadUser,

        [Parameter(Mandatory)]
        [int] $UserCount
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    $doubtful = @($Account | Where-Object { $_.IsLinkUnread })
    if ($doubtful.Count -gt 0) {
        $parts.Add("$($doubtful.Count) of $($Account.Count) krbtgt_ accounts could not be " +
            'assessed: the userAccountControl of the account that links to them was not read, ' +
            'so it may not be a read-only domain controller.')
    }
    if ($UnreadUser -gt 0) {
        $parts.Add("$UnreadUser of $UserCount user accounts could not be assessed: their " +
            'account name was not read.')
    }
    return $parts -join ' '
}
