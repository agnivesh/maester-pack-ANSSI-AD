function Get-MtAnssiAdGhostNote {
    <#
    .SYNOPSIS
    Writes the notes that end every result of ANSSI-AD-102.

    .DESCRIPTION
    Says that accounts of other domains that delegate are not read, how many targets with a port
    or an instance name count as held only through their HOST alias (an assumption), then the note
    of how the pack read the directory and that of List Object mode.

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

    $assumed = (@($Read.Account.Assumed) | Measure-Object -Sum).Sum
    $note = [System.Collections.Generic.List[string]]::new()
    $note.Add('Accounts of other domains that delegate are not read.')
    if ($assumed -gt 0) {
        $note.Add("$assumed targets with a port or an instance name were counted as held " +
            'because an account holds the HOST name of the host, which is an assumption: the ' +
            'service class is in the alias list of sPNMappings, but the KDC may not map a name ' +
            'with a port or instance.')
    }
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
