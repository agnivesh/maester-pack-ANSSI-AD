function ConvertFrom-MtAnssiAdExtendedDn {
    <#
    .SYNOPSIS
    Splits an extended distinguished name into the plain name and the SID.

    .DESCRIPTION
    With the control LDAP_SERVER_EXTENDED_DN_OID and Flag 1, a domain controller returns each name
    as <GUID=...>;<SID=S-...>;name, or as <GUID=...>;name for an object without a SID (MS-ADTS
    3.1.1.3.4.1.5). Returns DistinguishedName and Sid, which is empty when the value gives none.
    The SID is read only from the part that the domain controller puts in front, after the GUID:
    a name that contains the same characters never gives a SID.

    .PARAMETER Value
    The value, as the directory returned it.

    .EXAMPLE
    (ConvertFrom-MtAnssiAdExtendedDn -Value $value).Sid

    Returns the SID of the object, for example S-1-5-21-1-2-3-519.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Value
    )

    $pattern = '^<GUID=[0-9a-f-]+>;(?:<SID=([^<>]+)>;)?(.+)$'
    if ($Value -notmatch $pattern) {
        return [pscustomobject]@{ DistinguishedName = $Value; Sid = '' }
    }
    $name, $sid = $Matches[2], [string]$Matches[1]
    if ($sid -notmatch '^S-1-\d+(-\d+)+$') { $sid = '' }
    return [pscustomobject]@{ DistinguishedName = $name; Sid = $sid }
}

function Send-MtAnssiAdExtendedDnRequest {
    <#
    .SYNOPSIS
    Sends one search that asks for extended distinguished names, for Search-MtAnssiAdDnReference.

    .DESCRIPTION
    Adds the control LDAP_SERVER_EXTENDED_DN_OID (1.2.840.113556.1.4.529) with Flag 1, for SIDs as
    text (MS-ADTS 3.1.1.3.4.1.5). The control is critical, so a server that does not know it
    refuses the search. Throws when the search does not succeed.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER SearchBase
    Where to search.

    .PARAMETER Filter
    The LDAP filter.

    .PARAMETER Scope
    Base, OneLevel or Subtree.

    .PARAMETER Attribute
    The attribute to read, with a range option if needed.

    .EXAMPLE
    Send-MtAnssiAdExtendedDnRequest -Connection $connection -SearchBase $dn -Scope Base `
        -Filter '(objectClass=*)' -Attribute 'member;range=1500-*'

    Returns the response.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)] [object] $Connection,
        [Parameter(Mandatory)] [string] $SearchBase,
        [Parameter(Mandatory)] [string] $Filter,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [string] $Attribute
    )

    $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
        -ArgumentList @($SearchBase, $Filter,
        [System.DirectoryServices.Protocols.SearchScope]$Scope, [string[]]@($Attribute))
    $flag = [System.DirectoryServices.Protocols.ExtendedDNFlag]::StandardString
    $control = New-Object -TypeName System.DirectoryServices.Protocols.ExtendedDNControl `
        -ArgumentList $flag
    [void]$request.Controls.Add($control)
    return Send-MtAnssiAdLdapRequest -Connection $Connection -Request $request
}

function Get-MtAnssiAdDnReferenceValue {
    <#
    .SYNOPSIS
    Reads the names that one entry of an extended search refers to, long lists to their end.

    .DESCRIPTION
    Returns one object per value, with DistinguishedName (the plain name) and Sid
    (ConvertFrom-MtAnssiAdExtendedDn). When the directory returned a first range, such as
    member;range=0-1499, the next ones are read with the same control, from the plain name of the
    entry. Throws when a range does not come back or does not start where it must, or when there
    are values in ranges but not in exactly one, so a caller never works on part of the list.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER Entry
    The entry, as the directory returned it.

    .PARAMETER DistinguishedName
    The plain name of the entry.

    .PARAMETER Attribute
    The attribute, without a range.

    .EXAMPLE
    Get-MtAnssiAdDnReferenceValue -Connection $connection -Entry $entry -DistinguishedName $dn `
        -Attribute member

    Returns the members of the group with their SIDs.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Connection,
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string] $DistinguishedName,
        [Parameter(Mandatory)] [string] $Attribute
    )

    $name = Select-MtAnssiAdLdapRange -Entry $Entry -Name $Attribute
    if (-not $name -and -not (Test-MtAnssiAdPopulatedRange -Entry $Entry -Name $Attribute)) {
        $name = @($Entry.Attributes.AttributeNames | Where-Object { $_ -eq $Attribute })[0]
        if (-not $name) { return }
    }
    $start = 0
    while ($true) {
        $next = Get-MtAnssiAdNextRangeStart -Name $name -Start $start
        if ($null -eq $next) {
            throw "The directory did not return the values of $Attribute from $start on " +
            "$DistinguishedName."
        }
        foreach ($value in $Entry.Attributes[$name].GetValues([string])) {
            ConvertFrom-MtAnssiAdExtendedDn -Value $value
        }
        if ($next -eq 0) { return }
        $start = $next
        $response = Send-MtAnssiAdExtendedDnRequest -Connection $Connection -Scope Base `
            -SearchBase $DistinguishedName -Filter '(objectClass=*)' `
            -Attribute "$Attribute;range=$start-*"
        $Entry = @($response.Entries)[0]
        $name = Select-MtAnssiAdLdapRange -Entry $Entry -Name $Attribute
    }
}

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
