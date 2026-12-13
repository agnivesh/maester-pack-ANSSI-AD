function Format-MtAnssiAdCaHostGap {
    <#
    .SYNOPSIS
    Writes the sentences that say which servers could not be recognised as those of a CA.

    .DESCRIPTION
    One sentence for each CA whose host was not accepted on the objects of its CA, with the
    reason, and one when the certificates of the CAs could not be read at all. Names are escaped
    for markdown. Returns nothing when every host was accepted.

    .PARAMETER Read
    The result of Get-MtAnssiAdPkiContainerAssessment.

    .PARAMETER SafeIdentity
    The identity that read, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Format-MtAnssiAdCaHostGap -Read $read -SafeIdentity $reader.SafeIdentity

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Read,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    foreach ($item in $Read.UnverifiedHost) {
        "The host $(Get-MtSafeMarkdown $item.HostName) of the CA " +
        "$(Get-MtSafeMarkdown $item.CaName) was not accepted on the objects of its CA. " +
        $item.Reason
    }
    if ($Read.CertificateFailure) {
        $failure = Format-MtAnssiAdReadFailure -Subject 'The certificates of the CAs' `
            -ErrorRecord $Read.CertificateFailure -SafeIdentity $SafeIdentity
        "$failure No server could be recognised as that of a CA."
    }
}
