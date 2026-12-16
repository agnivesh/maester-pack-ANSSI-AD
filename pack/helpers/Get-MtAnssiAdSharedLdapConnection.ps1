function Get-MtAnssiAdSharedLdapConnection {
    <#
    .SYNOPSIS
    Returns the pack's shared LDAP connection for an endpoint, opening it on first use.

    .DESCRIPTION
    Keeps one bound connection in a variable of the pack's module, with a key made of everything
    that decides how the connection is opened: the server, the port, the TLS mode and whether the
    certificate check is skipped. The search base is not part of the key, because it does not open
    the connection. Authentication is fixed by Open-MtAnssiAdLdapConnection (Negotiate, as the
    identity running Maester, no credential), so it needs no part in the key.

    A later call with the same key returns the kept connection instead of binding again. A call
    with another key disposes of the kept connection and opens a new one. When the opening fails,
    nothing is kept and the error is thrown.

    The connection belongs to this cache: callers must not dispose of it. It is disposed when the
    endpoint changes or when Close-MtAnssiAdSharedLdapConnection drops it, for example after a
    transport failure.

    .PARAMETER Endpoint
    The endpoint returned by Get-MtAnssiAdLdapEndpoint.

    .EXAMPLE
    $connection = Get-MtAnssiAdSharedLdapConnection -Endpoint $endpoint

    Returns the bound connection for that endpoint, reused across the searches of a run.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Endpoint
    )

    $parts = @([string]$Endpoint.Server, [string]$Endpoint.Port, [string]$Endpoint.TlsMode,
        [string]$Endpoint.SkipCertificateCheck)
    $key = ($parts | ForEach-Object { $_.ToLowerInvariant() }) -join [char]0
    $shared = $script:MtAnssiAdSharedLdapConnection
    if ($null -ne $shared -and $shared.Key -eq $key) {
        return $shared.Connection
    }
    if ($null -ne $shared) {
        $script:MtAnssiAdSharedLdapConnection = $null
        $shared.Connection.Dispose()
    }
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $Endpoint
    $script:MtAnssiAdSharedLdapConnection = [pscustomobject]@{
        Key        = $key
        Connection = $connection
    }
    return $connection
}
