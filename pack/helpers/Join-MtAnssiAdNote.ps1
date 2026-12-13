function Join-MtAnssiAdNote {
    <#
    .SYNOPSIS
    Joins the sentences of a result and gives the note about Maester's credential once.

    .DESCRIPTION
    Each read by the pack brings the same note when Maester was given a credential
    (Get-MtAnssiAdReadContext), and a check can report several reads. Empty sentences are left
    out, and the note stays where it first appears.

    .PARAMETER Note
    The sentences, in order.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Join-MtAnssiAdNote -Note $readNote, $memberNote -Evidence $context.Evidence

    Returns one text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()]
        [string[]] $Note,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $text = @($Note | Where-Object { $_ }) -join ' '
    $state = [pscustomobject]@{ ProtocolEvidence = $Evidence }
    $credential = (Get-MtAnssiAdReadContext -State $state).CredentialNote
    if (-not $credential -or -not $text.Contains($credential)) { return $text }
    $end = $text.IndexOf($credential) + $credential.Length
    return $text.Substring(0, $end) + $text.Substring($end).Replace($credential, '')
}
