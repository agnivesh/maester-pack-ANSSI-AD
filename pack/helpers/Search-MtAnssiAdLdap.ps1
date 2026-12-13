function Search-MtAnssiAdLdap {
    <#
    .SYNOPSIS
    Searches the directory over the pack's own LDAP connection (Maester's DC and TLS mode).

    .DESCRIPTION
    Opens a connection with Open-MtAnssiAdLdapConnection, as the identity running Maester, and
    runs one paged search (Get-MtAnssiAdSearchRequest). Each entry becomes an object with its
    DistinguishedName and an Attribute table from ConvertFrom-MtAnssiAdLdapEntry, which reads
    ranged attributes to their end. The connection is always disposed.

    It throws when the connection details are not usable, the bind or a request fails, or a page
    or a range does not end with Success: a caller never works on part of the data.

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

    .PARAMETER SecurityDescriptorFlags
    The parts of nTSecurityDescriptor to read through BinaryAttribute: 1 owner, 2 group, 4 DACL,
    added. The SACL (8) is refused: it needs a right the identity running Maester usually lacks.

    .EXAMPLE
    Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Filter '(objectClass=group)' `
        -Attribute member

    Returns every group of the domain with all its members.
    #>
    [CmdletBinding(PositionalBinding = $false)]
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
        [string] $Scope = 'Subtree',

        [ValidateRange(1, 7)]
        [int] $SecurityDescriptorFlags = 0
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    if (-not $SearchBase) { $SearchBase = $endpoint.SearchBase }
    $names = [string[]]@(@($Attribute) + @($BinaryAttribute))
    $sdFlags = $SecurityDescriptorFlags
    $rows = [System.Collections.Generic.List[object]]::new()
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint
    try {
        $cookie = [byte[]]@()
        do {
            $request = Get-MtAnssiAdSearchRequest -SearchBase $SearchBase -Filter $Filter `
                -Scope $Scope -Name $names -Cookie $cookie -SecurityDescriptorFlags $sdFlags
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
