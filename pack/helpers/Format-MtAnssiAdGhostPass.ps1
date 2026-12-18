function Format-MtAnssiAdGhostPass {
    <#
    .SYNOPSIS
    Writes the sentence of a passing ANSSI-AD-102.

    .DESCRIPTION
    Says that no account delegates, or that every target is held by an account, and adds the note.

    .PARAMETER Read
    The result of Get-MtAnssiAdGhostDelegation.

    .PARAMETER Note
    The note that ends the sentence.

    .EXAMPLE
    Format-MtAnssiAdGhostPass -Read $read -Note $note

    Returns the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [AllowEmptyString()] [string] $Note = ''
    )

    if ($Read.Total -eq 0) {
        return "No account has constrained delegation (msDS-AllowedToDelegateTo). $Note".Trim()
    }
    return ("Every delegation target of the $($Read.Total) accounts with constrained delegation " +
        "is held by an account of the domain, directly or through its HOST alias. $Note").Trim()
}
