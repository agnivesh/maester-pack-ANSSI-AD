function Search-MtAnssiAdLdap {
    <#
    .SYNOPSIS
    Searches the directory over the pack's own LDAP connection, on the domain controller and with
    the TLS mode of Maester's connection.

    .DESCRIPTION
    Opens a connection with Open-MtAnssiAdLdapConnection, as the identity running Maester, and
    runs one paged search (pages of 1000). Each entry becomes an object with its
    DistinguishedName and an Attribute table from ConvertFrom-MtAnssiAdLdapEntry, which reads
    ranged attributes to their end. The connection is always disposed.

    It throws when the connection details are not usable, the bind or a request fails, or a page
    or a range does not end with Success, so a caller never works on part of the data.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Filter
    The LDAP filter, such as (objectClass=group).

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes, such as objectSid.

    .PARAMETER SearchBase
    Where to search. Defaults to the domain naming context of Maester's connection.

    .PARAMETER Scope
    Base, OneLevel or Subtree (the default).

    .EXAMPLE
    Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Filter '(objectClass=group)' `
        -Attribute member

    Returns every group of the domain with all its members.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $Filter,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),

        [string] $SearchBase,

        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree'
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    if (-not $SearchBase) { $SearchBase = $endpoint.SearchBase }
    $names = [string[]]@(@($Attribute) + @($BinaryAttribute))
    $rows = [System.Collections.Generic.List[object]]::new()
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint
    try {
        $cookie = [byte[]]@()
        do {
            $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
                -ArgumentList @($SearchBase, $Filter,
                [System.DirectoryServices.Protocols.SearchScope]$Scope, $names)
            $paging = New-Object `
                -TypeName System.DirectoryServices.Protocols.PageResultRequestControl `
                -ArgumentList 1000
            $paging.Cookie = $cookie
            [void]$request.Controls.Add($paging)

            $response = Send-MtAnssiAdLdapRequest -Connection $connection -Request $request
            foreach ($entry in $response.Entries) {
                $rows.Add([pscustomobject]@{
                        DistinguishedName = [string]$entry.DistinguishedName
                        Attribute         = ConvertFrom-MtAnssiAdLdapEntry -Entry $entry `
                            -BinaryAttribute $BinaryAttribute -Connection $connection
                    })
            }

            $cookie = [byte[]]@()
            foreach ($control in $response.Controls) {
                $isPaging = $control -is `
                    [System.DirectoryServices.Protocols.PageResultResponseControl]
                if ($isPaging -and $null -ne $control.Cookie) { $cookie = [byte[]]$control.Cookie }
            }
        } while ($cookie.Length -gt 0)
    } finally {
        $connection.Dispose()
    }

    Write-Verbose "Read $($rows.Count) entries under $SearchBase from $($endpoint.Server)."
    return $rows.ToArray()
}
