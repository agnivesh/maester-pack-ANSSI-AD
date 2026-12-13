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
