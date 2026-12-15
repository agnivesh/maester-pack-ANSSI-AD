function Get-MtAnssiAdManagedAccountGap {
    <#
    .SYNOPSIS
    Says what keeps the managed service accounts check from passing, and what its result must say.

    .DESCRIPTION
    An enabled account whose enabled state or password date was not read cannot be judged: it is
    in Unread and in Gap. So are a failed search of the pack (standalone and delegated accounts
    were not looked for) and List Object mode. Gap is empty when nothing prevents a pass.

    Note holds the sentences for every result: which accounts only Maester and which only the
    pack's search identified (Format-MtAnssiAdSourceGap; only gMSAs and accounts that hide their
    class can be compared, because Maester gives no class for the others), how the pack read,
    the note on List Object mode and the limit on containers that cannot be listed.

    .PARAMETER Account
    The result of Get-MtAnssiAdManagedServiceAccount.

    .PARAMETER Read
    The result of Read-MtAnssiAdManagedServiceAccount.

    .PARAMETER ListObject
    The result of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Get-MtAnssiAdManagedAccountGap -Account $accounts -Read $read -ListObject $listObject

    Returns Unread, Gap and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [object] $Read,

        [Parameter(Mandatory)]
        [object] $ListObject
    )

    $unread = @($Account | Where-Object {
            $null -eq $_.Enabled -or ($_.Enabled -eq $true -and -not $_.PasswordRead) })
    $gap = ''
    if ($unread.Count -gt 0) {
        $gap = "$($unread.Count) of $($Account.Count) managed service accounts could not be " +
        "assessed ($(Format-MtAnssiAdObjectName -InputObject $unread)): their " +
        'userAccountControl or pwdLastSet was not returned. '
    }
    $note = ''
    if ($Read.Reason) {
        $gap += "The pack's own search failed, so the standalone and delegated managed service " +
        "accounts that Maester does not identify were not looked for. $($Read.Reason) "
    } else {
        $note = Format-MtAnssiAdSourceGap -Kind 'managed service accounts' `
            -OnlyPack @($Account | Where-Object { $_.Source -eq 'Pack' -and
                    $_.Type -in 'gMSA', 'Unknown' } | ForEach-Object { $_.Name }) `
            -OnlyMaester @($Account | Where-Object { $_.Source -eq 'Maester' } |
                ForEach-Object { $_.Name })
    }
    $parts = @($note, $Read.Note, $ListObject.Note, (Get-MtAnssiAdListContentsLimit)) -ne ''
    return [pscustomobject]@{
        Unread = $unread
        Gap    = ($gap + $ListObject.Gap).Trim()
        Note   = $parts -join ' '
    }
}
