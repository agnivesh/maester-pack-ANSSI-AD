function Search-MtAnssiAdLdapUser {
    <#
    .SYNOPSIS
    Reads the user accounts of the domain over LDAP, on the domain controller and with the TLS
    mode of Maester's connection.

    .DESCRIPTION
    Opens a connection with Open-MtAnssiAdLdapConnection, as the identity running Maester, and
    runs one paged search (pages of 1000) under DefaultNamingContext with a fixed filter,
    (&(objectCategory=person)(objectClass=user)), and fixed attributes: distinguishedName,
    sAMAccountName, userAccountControl and primaryGroupID. Each entry becomes a row from
    ConvertTo-MtAnssiAdLdapUser. The connection is always disposed.

    This is the network boundary of the pack: unit tests mock it. It throws when the connection
    details are not usable, the bind or a request fails, or a page ends with any result other
    than Success, so a caller never works on part of the users.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Search-MtAnssiAdLdapUser -Evidence $adState.ProtocolEvidence

    Returns one row for each user account.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    $filter = '(&(objectCategory=person)(objectClass=user))'
    $attributes = [string[]]@(
        'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID')
    $rows = [System.Collections.Generic.List[object]]::new()
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint
    try {
        $cookie = [byte[]]@()
        do {
            $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
                -ArgumentList @($endpoint.SearchBase, $filter,
                [System.DirectoryServices.Protocols.SearchScope]::Subtree, $attributes)
            $paging = New-Object `
                -TypeName System.DirectoryServices.Protocols.PageResultRequestControl `
                -ArgumentList 1000
            $paging.Cookie = $cookie
            [void]$request.Controls.Add($paging)

            $response = $connection.SendRequest($request)
            if ($response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                throw "The search for user accounts ended with $($response.ResultCode)."
            }
            foreach ($entry in $response.Entries) {
                $values = @{}
                foreach ($name in $entry.Attributes.AttributeNames) {
                    $values[[string]$name] = @($entry.Attributes[[string]$name].GetValues([string]))
                }
                $rows.Add((ConvertTo-MtAnssiAdLdapUser -DistinguishedName $entry.DistinguishedName `
                            -Attribute $values))
            }

            $cookie = [byte[]]@()
            foreach ($control in $response.Controls) {
                $isPaging = $control -is `
                    [System.DirectoryServices.Protocols.PageResultResponseControl]
                if ($isPaging -and $null -ne $control.Cookie) {
                    $cookie = [byte[]]$control.Cookie
                }
            }
        } while ($cookie.Length -gt 0)
    } finally {
        $connection.Dispose()
    }

    Write-Verbose "Read $($rows.Count) user accounts from $($endpoint.Server)."
    return $rows.ToArray()
}
