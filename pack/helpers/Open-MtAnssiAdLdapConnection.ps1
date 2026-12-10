function Open-MtAnssiAdLdapConnection {
    <#
    .SYNOPSIS
    Opens a read-only LDAP connection to the domain controller of Maester's connection, as the
    identity that runs Maester.

    .DESCRIPTION
    Connects to the endpoint from Get-MtAnssiAdLdapEndpoint with the same TLS mode as Maester's
    connection: port 636 with SSL for Ldaps, port 389 then StartTLS for StartTls. It binds with
    AuthType Negotiate and no credential, so the directory sees the identity running Maester (on
    Windows the logged-on account, elsewhere the default Kerberos ticket). It uses LDAP version 3,
    does not chase referrals, and stops a request after two minutes.

    When Maester skipped the certificate check, the check is skipped here too. Where the platform
    cannot skip it, the certificate is checked as usual and the bind fails if it is not trusted.

    The caller must dispose of the connection. On any failure the connection is disposed and the
    error is thrown.

    .PARAMETER Endpoint
    The endpoint returned by Get-MtAnssiAdLdapEndpoint.

    .EXAMPLE
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint

    Returns a bound System.DirectoryServices.Protocols.LdapConnection.
    #>
    [CmdletBinding()]
    [OutputType([System.DirectoryServices.Protocols.LdapConnection])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Endpoint
    )

    $identifier = New-Object -TypeName System.DirectoryServices.Protocols.LdapDirectoryIdentifier `
        -ArgumentList @($Endpoint.Server, $Endpoint.Port, $false, $false)
    $connection = New-Object -TypeName System.DirectoryServices.Protocols.LdapConnection `
        -ArgumentList $identifier
    try {
        $connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
        $connection.Timeout = [timespan]::FromMinutes(2)
        $options = $connection.SessionOptions
        $options.ProtocolVersion = 3
        $options.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        if ($Endpoint.SkipCertificateCheck) {
            try {
                $options.VerifyServerCertificate = { $true }
            } catch {
                Write-Verbose ("The certificate check cannot be skipped on this platform: " +
                    "$($_.Exception.Message) The bind checks the certificate.")
            }
        }
        if ($Endpoint.TlsMode -eq 'Ldaps') {
            $options.SecureSocketLayer = $true
        } else {
            $controls = New-Object `
                -TypeName System.DirectoryServices.Protocols.DirectoryControlCollection
            $options.StartTransportLayerSecurity($controls)
        }
        Write-Verbose "Binding to $($Endpoint.Server):$($Endpoint.Port) ($($Endpoint.TlsMode))."
        $connection.Bind()
        return $connection
    } catch {
        $connection.Dispose()
        throw
    }
}
