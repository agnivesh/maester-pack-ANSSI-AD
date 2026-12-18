function Send-MtAnssiAdLdapRequestWithRetry {
    <#
    .SYNOPSIS
    Sends one LDAP request on the shared connection, and once more on a fresh one after a
    transport failure.

    .DESCRIPTION
    The shared connection (Get-MtAnssiAdSharedLdapConnection) is kept for the whole run, so the
    domain controller may have dropped it while it was idle. After a transport failure
    (Test-MtAnssiAdLdapTransportError) this drops the connection and sends the request again on a
    new one, as Search-MtAnssiAdLdap does for a search. Any other error, and a second transport
    failure, is thrown.

    .PARAMETER Endpoint
    The result of Get-MtAnssiAdLdapEndpoint.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Request
    The System.DirectoryServices.Protocols.SearchRequest to send.

    .EXAMPLE
    Send-MtAnssiAdLdapRequestWithRetry -Endpoint $endpoint -Evidence $evidence -Request $request

    Returns the response of the request.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Endpoint,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence,
        [Parameter(Mandatory)] [object] $Request
    )

    $attempt = 0
    while ($true) {
        try {
            $connection = Get-MtAnssiAdSharedLdapConnection -Endpoint $Endpoint `
                -Evidence $Evidence
            return Send-MtAnssiAdLdapRequest -Connection $connection -Request $Request
        } catch {
            if (-not (Test-MtAnssiAdLdapTransportError -ErrorRecord $_)) { throw }
            Close-MtAnssiAdSharedLdapConnection
            if ($attempt++ -gt 0) { throw }
        }
    }
}
