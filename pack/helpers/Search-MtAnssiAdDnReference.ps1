function Search-MtAnssiAdDnReference {
    <#
    .SYNOPSIS
    Reads the objects that an attribute refers to, with their SIDs, also those of other domains.

    .DESCRIPTION
    A domain controller cannot search an object of another domain, but it knows the GUID, the SID
    and the name of every object that one of its own refers to (Microsoft, "Phantoms, tombstones,
    and the infrastructure master"). It returns them when the search asks for extended names
    (MS-ADTS 3.1.1.3.4.1.5).

    Returns one object per entry, with DistinguishedName and Reference, a list of objects with
    DistinguishedName and Sid. Both names are plain, as any other search of the pack returns them,
    so that they can be compared. Sid is empty when the domain controller gives none.

    Uses the domain controller and TLS mode of Maester's connection, as the identity running
    Maester. Not paged: for searches that find few entries. Throws when the bind or a request
    fails, or the directory does not return everything.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Filter
    The LDAP filter.

    .PARAMETER Attribute
    The attribute to read, whose values are distinguished names.

    .PARAMETER SearchBase
    Where to search. Defaults to the domain naming context of Maester's connection.

    .PARAMETER Scope
    Base, OneLevel or Subtree (the default).

    .EXAMPLE
    Search-MtAnssiAdDnReference -Evidence $adState.ProtocolEvidence -SearchBase $groupDn `
        -Scope Base -Filter '(objectClass=*)' -Attribute member

    Returns the group with its members and their SIDs.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $Filter,

        [Parameter(Mandatory)]
        [string] $Attribute,

        [string] $SearchBase,

        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree'
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    if (-not $SearchBase) { $SearchBase = $endpoint.SearchBase }
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint
    try {
        $response = Send-MtAnssiAdExtendedDnRequest -Connection $connection -Scope $Scope `
            -SearchBase $SearchBase -Filter $Filter -Attribute $Attribute
        foreach ($entry in $response.Entries) {
            $name = ConvertFrom-MtAnssiAdExtendedDn -Value ([string]$entry.DistinguishedName)
            [pscustomobject]@{
                DistinguishedName = $name.DistinguishedName
                Reference         = @(Get-MtAnssiAdDnReferenceValue -Connection $connection `
                        -Entry $entry -DistinguishedName $name.DistinguishedName `
                        -Attribute $Attribute)
            }
        }
    } finally {
        $connection.Dispose()
    }
}
