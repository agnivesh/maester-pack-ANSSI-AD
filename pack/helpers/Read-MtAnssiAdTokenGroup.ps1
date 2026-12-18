function Read-MtAnssiAdTokenGroup {
    <#
    .SYNOPSIS
    Reads the SIDs of the token of the identity that the pack's LDAP connection is bound as.

    .DESCRIPTION
    tokenGroups is a constructed, operational attribute of the root DSE (MS-ADTS 3.1.1.3.2): it
    holds the SIDs from the transitive group membership of the bound identity, as the domain
    controller that answers computes them, and the server returns it only when the request names
    it. It is absent when no global catalog can be reached to evaluate the memberships. The
    request goes to the same server, with the same TLS mode and identity as Search-MtAnssiAdLdap,
    and is sent once more on a fresh connection after a transport failure
    (Send-MtAnssiAdLdapRequestWithRetry).

    Returns Sid (the SIDs as text; empty when the attribute is absent; a value that is not a SID
    is left out) and Server. Throws when the details of the connection are missing, the request
    fails, or the root DSE gives no entry.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdTokenGroup -Evidence $adState.ProtocolEvidence

    Returns Sid and Server.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
        -ArgumentList @('', '(objectClass=*)',
        [System.DirectoryServices.Protocols.SearchScope]::Base, [string[]]@('tokenGroups'))
    $response = Send-MtAnssiAdLdapRequestWithRetry -Endpoint $endpoint -Evidence $Evidence `
        -Request $request
    $entry = @($response.Entries)[0]
    if ($null -eq $entry) {
        throw "The domain controller $($endpoint.Server) returned no root DSE entry."
    }

    $sids = [System.Collections.Generic.List[string]]::new()
    $attribute = $entry.Attributes['tokenGroups']
    if ($null -ne $attribute) {
        foreach ($bytes in @($attribute.GetValues([byte[]]))) {
            $sid = ConvertFrom-MtAnssiAdSidByte -Byte $bytes
            if ($sid) { $sids.Add($sid) }
        }
    }
    return [pscustomobject]@{ Sid = $sids.ToArray(); Server = $endpoint.Server }
}
