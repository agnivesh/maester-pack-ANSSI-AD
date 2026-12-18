function Get-MtAnssiAdGhostNote {
    <#
    .SYNOPSIS
    Writes the notes that end every result of ANSSI-AD-102.

    .DESCRIPTION
    Says that accounts of other domains that delegate are not read, why the forest or the mapping
    was not read, then the note of how the pack read the directory and that of List Object mode.

    .PARAMETER Read
    The result of Get-MtAnssiAdGhostDelegation.

    .PARAMETER ListObject
    The result of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Get-MtAnssiAdGhostNote -Read $read -ListObject $listObject

    Returns the sentences, joined by a space.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $ListObject
    )

    $note = [System.Collections.Generic.List[string]]::new()
    $note.Add('Accounts of other domains that delegate are not read.')
    if ($Read.ForestReason) {
        $why = Get-MtSafeMarkdown $Read.ForestReason
        $note.Add("The domains of the forest were not read ($why), " +
            'so this domain is not taken for the only one.')
    }
    if ($Read.MappingReason) {
        $note.Add("$(Get-MtSafeMarkdown $Read.MappingReason) HOST aliases were not looked up.")
    }
    $note.Add($Read.ReadNote)
    $note.Add($ListObject.Note)
    return ($note | Where-Object { $_ }) -join ' '
}
