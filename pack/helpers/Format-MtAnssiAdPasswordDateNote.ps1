function Format-MtAnssiAdPasswordDateNote {
    <#
    .SYNOPSIS
    Writes the notes about the accounts that have no password date.

    .DESCRIPTION
    Says how many accounts have pwdLastSet 0 (not judged, they do not block a pass) and how many
    accounts could not be assessed, with the error of the read when there was one.

    .PARAMETER Gap
    The result of Get-MtAnssiAdPasswordDateGap.

    .PARAMETER Total
    The number of user and computer accounts.

    .EXAMPLE
    Format-MtAnssiAdPasswordDateNote -Gap $gap -Total 120

    Returns the notes as one text, empty when every account has a date.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Gap,
        [Parameter(Mandatory)] [int] $Total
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
    return ($notes -join ' ').Trim()
}
