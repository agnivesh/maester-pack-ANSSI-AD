function Get-MtAnssiAdSharedLdapConnection {
    <#
    .SYNOPSIS
    Returns the pack's shared LDAP connection for an endpoint, opening it on first use.

    .DESCRIPTION
    Keeps one bound connection in a variable of the pack's module, with a key made of everything
    that decides how the connection is opened: the server, the port, the TLS mode, whether the
    certificate check is skipped, and the current identity (Get-MtAnssiAdCurrentIdentity), so a
    later run under another principal does not reuse the old bind. The search base is not part of
    the key, because it does not open the connection. Authentication is fixed by
    Open-MtAnssiAdLdapConnection (Negotiate, as the identity running Maester, no credential).
    The connection is also scoped to one evidence object: reuse requires the same
    ProtocolEvidence reference, so a new collection (a new run, or after Disconnect-Maester
    cleared the cached state) never inherits the previous bind, whose Kerberos principal the
    pack cannot read off Windows. The connection is disposed when the module is removed
    (OnRemove, registered once here).

    A later call with the same key returns the kept connection instead of binding again. A call
    with another key disposes of the kept connection and opens a new one. When the opening fails,
    nothing is kept and the error is thrown.

    The connection belongs to this cache: callers must not dispose of it. It is disposed when the
    endpoint changes or when Close-MtAnssiAdSharedLdapConnection drops it, for example after a
    transport failure.

    .PARAMETER Endpoint
    The endpoint returned by Get-MtAnssiAdLdapEndpoint.

    .PARAMETER Evidence
    The ProtocolEvidence of the search. Reuse requires the same object, as in the run caches.

    .EXAMPLE
    $connection = Get-MtAnssiAdSharedLdapConnection -Endpoint $endpoint `
        -Evidence $adState.ProtocolEvidence

    Returns the bound connection for that endpoint, reused across the searches of a run.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Endpoint,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $parts = @([string]$Endpoint.Server, [string]$Endpoint.Port, [string]$Endpoint.TlsMode,
        [string]$Endpoint.SkipCertificateCheck, (Get-MtAnssiAdCurrentIdentity))
    $key = ($parts | ForEach-Object { $_.ToLowerInvariant() }) -join [char]0
    $shared = $script:MtAnssiAdSharedLdapConnection
    if ($null -ne $shared -and $shared.Key -eq $key -and
        [object]::ReferenceEquals($shared.Evidence, $Evidence)) {
        return $shared.Connection
    }
    if ($null -ne $shared) {
        $script:MtAnssiAdSharedLdapConnection = $null
        try { $shared.Connection.Dispose() } catch {
            Write-Verbose "Disposing the shared LDAP connection failed: $($_.Exception.Message)"
        }
    }
    if (-not $script:MtAnssiAdSharedLdapCleanupRegistered) {
        $script:MtAnssiAdSharedLdapCleanupRegistered = $true
        $ExecutionContext.SessionState.Module.OnRemove = { Close-MtAnssiAdSharedLdapConnection }
    }
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $Endpoint
    $script:MtAnssiAdSharedLdapConnection = [pscustomobject]@{
        Key        = $key
        Evidence   = $Evidence
        Connection = $connection
    }
    return $connection
}
