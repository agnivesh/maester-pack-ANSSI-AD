function Search-MtAnssiAdLdap {
    <#
    .SYNOPSIS
    Searches the directory over the pack's own LDAP connection (Maester's DC and TLS mode).

    .DESCRIPTION
    Takes the shared connection of Get-MtAnssiAdSharedLdapConnection, as the identity running
    Maester, and runs one paged search (Get-MtAnssiAdSearchRequest). Each entry becomes an object
    with its DistinguishedName and an Attribute table from ConvertFrom-MtAnssiAdLdapEntry, which
    reads ranged attributes to their end. The shared connection is reused across a run and not
    disposed here; after a transport failure it is dropped and the search retried once on a fresh
    connection. It throws when the details are not usable, the bind or a request fails, or a page
    or range does not end with Success, so no caller works on part of the data.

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
    Parts of nTSecurityDescriptor via BinaryAttribute: 1 owner, 2 group, 4 DACL. SACL (8) refused.

    .EXAMPLE
    Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Filter '(objectClass=group)' `
        -Attribute member
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence,
        [Parameter(Mandatory)] [string] $Filter,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Attribute,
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
    $rows = [System.Collections.Generic.List[object]]::new()
    $attempt = 0
    while ($true) {
        try {
            $connection = Get-MtAnssiAdSharedLdapConnection -Endpoint $endpoint `
                -Evidence $Evidence
            $cookie = [byte[]]@()
            do {
                $request = Get-MtAnssiAdSearchRequest -SearchBase $SearchBase -Filter $Filter `
                    -Scope $Scope -Name $names -Cookie $cookie `
                    -SecurityDescriptorFlags $SecurityDescriptorFlags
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
                    if ($isPaging -and $null -ne $control.Cookie) {
                        $cookie = [byte[]]$control.Cookie
                    }
                }
            } while ($cookie.Length -gt 0)
            break
        } catch {
            if (Test-MtAnssiAdLdapTransportError -ErrorRecord $_) {
                Close-MtAnssiAdSharedLdapConnection
                if ($attempt -eq 0) {
                    $attempt++
                    $rows.Clear()
                    continue
                }
            }
            throw
        }
    }
    Write-Verbose "Read $($rows.Count) entries under $SearchBase from $($endpoint.Server)."
    return $rows.ToArray()
}
