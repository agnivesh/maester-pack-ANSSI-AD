function Send-MtAnssiAdLdapRequest {
    <#
    .SYNOPSIS
    Sends one LDAP request and returns the response, or throws when it did not succeed.

    .DESCRIPTION
    A search that ends with any result other than Success, such as SizeLimitExceeded or
    InsufficientAccessRights, may have returned part of the entries. The caller must never work
    on part of the data, so this function throws instead of returning such a response.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER Request
    The request to send, a System.DirectoryServices.Protocols.SearchRequest.

    .EXAMPLE
    $response = Send-MtAnssiAdLdapRequest -Connection $connection -Request $request

    Returns the response of a search that succeeded.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Connection,

        [Parameter(Mandatory)]
        [object] $Request
    )

    $response = $Connection.SendRequest($Request)
    if ($response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
        throw "The search under $($Request.DistinguishedName) ended with $($response.ResultCode)."
    }
    return $response
}
