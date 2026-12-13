function Read-MtAnssiAdCaCertificate {
    <#
    .SYNOPSIS
    Reads the certificates of the CA objects, or returns the error of the search.

    .DESCRIPTION
    Wraps Search-MtAnssiAdCaCertificate for the checks that judge permissions first and need the
    certificates only to tell which CAs these belong to. A failure must not throw away what was
    already read, so it is returned in Failure, for the caller to report. Returns Object and
    Failure.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER ConfigurationNamingContext
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Read-MtAnssiAdCaCertificate -Evidence $evidence -ConfigurationNamingContext $configuration

    Returns the CA objects in Object, or the error record in Failure.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $ConfigurationNamingContext
    )

    $result = [pscustomobject]@{ Object = @(); Failure = $null }
    try {
        $result.Object = @(Search-MtAnssiAdCaCertificate -Evidence $Evidence `
                -ConfigurationNamingContext $ConfigurationNamingContext)
    } catch {
        $result.Failure = $_
    }
    return $result
}
