function Format-MtAnssiAdUnreadDelegation {
    <#
    .SYNOPSIS
    Writes the sentence that counts the accounts returned without their delegation targets.

    .DESCRIPTION
    The search for constrained delegation matches only accounts with a msDS-AllowedToDelegateTo
    value, so a row without one is unread data, not an account without delegation. With
    ProtocolTransitionOnly, a row counts only when its userAccountControl has
    TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000) or was not read: without that flag the account
    cannot use protocol transition, whatever its targets are. Returns an empty string when no
    row counts.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-AllowedToDelegateTo and
    userAccountControl.

    .PARAMETER ProtocolTransitionOnly
    Leaves out the accounts known to have no protocol transition.

    .EXAMPLE
    Format-MtAnssiAdUnreadDelegation -Row $rows

    Returns '1 of 3 accounts returned by the search ... could not be assessed: ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [switch] $ProtocolTransitionOnly
    )

    $unread = 0
    foreach ($item in $Row) {
        $targets = @($item.Attribute['msDS-AllowedToDelegateTo'] | Where-Object { $_ })
        if ($targets.Count -gt 0) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $noTransition = $null -ne $flags -and ($flags -band 0x1000000) -eq 0
        if ($ProtocolTransitionOnly -and $noTransition) { continue }
        $unread++
    }
    if ($unread -eq 0) { return '' }

    return "$unread of $($Row.Count) accounts returned by the search for constrained " +
    'delegation could not be assessed: their msDS-AllowedToDelegateTo values were not returned.'
}
