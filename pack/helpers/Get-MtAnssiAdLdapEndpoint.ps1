function Get-MtAnssiAdLdapEndpoint {
    <#
    .SYNOPSIS
    Returns where and how the pack reads the directory: the domain controller and TLS mode of
    Maester's own connection.

    .DESCRIPTION
    Reads the ProtocolEvidence that Get-MtADDomainState returns and keeps the same domain
    controller (ResolvedServer), the same TLS mode and the same search base (DefaultNamingContext).
    Ldaps gives port 636 with SSL; StartTls gives port 389 followed by StartTLS. Any other TLS mode
    is refused: the pack never reads the directory over plain LDAP.

    The certificate check is skipped only when Maester skipped it (SkipCertificateCheck is the
    boolean $true).

    Throws when the evidence is missing or incomplete; the caller reports the users as not
    assessed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdLdapEndpoint -Evidence $adState.ProtocolEvidence

    Returns Server, Port, TlsMode, SearchBase and SkipCertificateCheck.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence
    )

    if ($null -eq $Evidence) {
        throw 'Maester returned no details of its directory connection (ProtocolEvidence).'
    }
    $server = [string]$Evidence.ResolvedServer
    if ([string]::IsNullOrWhiteSpace($server)) {
        throw 'The details of the directory connection name no domain controller (ResolvedServer).'
    }
    $searchBase = [string]$Evidence.DefaultNamingContext
    if ([string]::IsNullOrWhiteSpace($searchBase)) {
        throw 'The details of the directory connection hold no search base (DefaultNamingContext).'
    }

    $tlsMode = [string]$Evidence.TlsMode
    $port = switch ($tlsMode) {
        'Ldaps' { 636; $tlsMode = 'Ldaps' }
        'StartTls' { 389; $tlsMode = 'StartTls' }
        default {
            throw "The TLS mode of the directory connection is '$tlsMode', not Ldaps or StartTls."
        }
    }

    return [pscustomobject]@{
        Server               = $server
        Port                 = $port
        TlsMode              = $tlsMode
        SearchBase           = $searchBase
        SkipCertificateCheck = $Evidence.SkipCertificateCheck -is [bool] -and
            $Evidence.SkipCertificateCheck
    }
}
