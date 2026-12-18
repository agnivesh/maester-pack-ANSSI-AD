function Format-MtAnssiAdPasswordDateNote {
    <#
    .SYNOPSIS
    Writes the notes of ANSSI-AD-082: accounts without a password date, and hidden accounts.

    .DESCRIPTION
    Says how many accounts have pwdLastSet 0 (not judged, they do not block a pass) and how many
    accounts could not be assessed, with the error of the read when there was one. Names the
    identity when the pack searched for these accounts itself, and adds the text about List
    Object mode, in which an account can be hidden.

    .PARAMETER Gap
    The result of Get-MtAnssiAdPasswordDateGap.

    .PARAMETER Total
    The number of user and computer accounts.

    .PARAMETER Context
    The result of Get-MtAnssiAdReadContext.

    .PARAMETER ListObject
    The result of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Format-MtAnssiAdPasswordDateNote -Gap $gap -Total 120 -Context $context `
        -ListObject $listObject

    Returns the notes as one text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Gap,
        [Parameter(Mandatory)] [int] $Total,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $ListObject
    )

    $notes = @()
    if ($Gap.NeverSet -gt 0) {
        $notes += "$($Gap.NeverSet) account(s) have pwdLastSet 0 (no password set, or one that " +
        'must be changed at next logon, as the disabled Guest account has by default). Their ' +
        'password is not older than 3 years, so they are not judged.'
    }
    if ($Gap.Unread -gt 0) {
        $notes += "$($Gap.Unread) of $Total user and computer accounts could not be assessed: " +
        'the domain controller returned no password date for them and no pwdLastSet 0. ' +
        $Gap.Failure
    }
    if ($Gap.NeverSet + $Gap.Unread -gt 0 -and -not $Gap.Failure) {
        $notes += Format-MtAnssiAdReadNote -Subject 'The accounts with pwdLastSet 0' `
            -Context $Context
    }
    $notes += $ListObject.Gap, $ListObject.Note
    return (@($notes | Where-Object { $_ }) -join ' ').Trim()
}
