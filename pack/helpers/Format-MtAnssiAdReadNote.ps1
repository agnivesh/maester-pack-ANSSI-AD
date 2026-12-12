function Format-MtAnssiAdReadNote {
    <#
    .SYNOPSIS
    Writes the sentence for a test result that says how the pack read the directory itself.

    .DESCRIPTION
    A test that reads data Maester does not collect (Search-MtAnssiAdLdap) names in its result
    what it read, as which identity, from which domain controller and over which TLS mode, and
    ends with the credential note of Get-MtAnssiAdReadContext. Every part of the context is
    already escaped for markdown; Subject is text of the test, not of the directory.

    .PARAMETER Subject
    What was read, as the start of the sentence, for example 'The groups'.

    .PARAMETER Context
    The context returned by Get-MtAnssiAdReadContext.

    .EXAMPLE
    Format-MtAnssiAdReadNote -Subject 'The groups' -Context $context

    Returns 'The groups were read by the pack as ... from ... over ..., the domain controller and
    TLS mode of Maester's connection.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)]
        [object] $Context
    )

    return "$Subject were read by the pack as $($Context.SafeIdentity) from $($Context.Server) " +
    "over $($Context.TlsMode), the domain controller and TLS mode of Maester's connection." +
    $Context.CredentialNote
}
