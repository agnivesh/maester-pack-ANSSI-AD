function Close-MtAnssiAdSharedLdapConnection {
    <#
    .SYNOPSIS
    Disposes of the pack's shared LDAP connection, if one is kept.

    .DESCRIPTION
    Drops the connection kept by Get-MtAnssiAdSharedLdapConnection and disposes of it, so the next
    search binds a fresh one. Does nothing when no connection is kept. The search uses it after a
    transport failure, which may have left the connection unusable, before it retries once.

    .EXAMPLE
    Close-MtAnssiAdSharedLdapConnection

    The next call to Get-MtAnssiAdSharedLdapConnection opens a new connection.
    #>
    [CmdletBinding()]
    param()

    $shared = $script:MtAnssiAdSharedLdapConnection
    if ($null -eq $shared) { return }
    $script:MtAnssiAdSharedLdapConnection = $null
    try { $shared.Connection.Dispose() } catch {
        Write-Verbose "Disposing the shared LDAP connection failed: $($_.Exception.Message)"
    }
}
