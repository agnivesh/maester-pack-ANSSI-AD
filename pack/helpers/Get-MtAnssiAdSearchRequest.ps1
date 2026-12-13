function Get-MtAnssiAdSearchRequest {
    <#
    .SYNOPSIS
    Builds one page request of a paged LDAP search for Search-MtAnssiAdLdap.

    .DESCRIPTION
    Returns a System.DirectoryServices.Protocols.SearchRequest for the base, filter, scope and
    attributes, with a paging control of 1000 entries carrying the cookie of the previous page.
    When SecurityDescriptorFlags is given, it also carries the LDAP_SERVER_SD_FLAGS control
    (1.2.840.113556.1.4.801, MS-ADTS 3.1.1.3.4.1.11) with those flags: 1 owner, 2 group, 4 DACL.
    Without the control the server returns all four parts, the SACL included, which needs
    ACCESS_SYSTEM_SECURITY to read.

    .PARAMETER SearchBase
    Where to search.

    .PARAMETER Filter
    The LDAP filter.

    .PARAMETER Scope
    Base, OneLevel or Subtree.

    .PARAMETER Name
    The attributes to read.

    .PARAMETER Cookie
    The paging cookie of the previous page; empty for the first page.

    .PARAMETER SecurityDescriptorFlags
    The parts of nTSecurityDescriptor to read; 0 sends no SD flags control.

    .EXAMPLE
    Get-MtAnssiAdSearchRequest -SearchBase $base -Filter '(objectClass=*)' -Scope Base `
        -Name 'nTSecurityDescriptor' -Cookie @() -SecurityDescriptorFlags 7

    Returns the request for the owner, group and DACL of the base object.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([System.DirectoryServices.Protocols.SearchRequest])]
    param(
        [Parameter(Mandatory)]
        [string] $SearchBase,

        [Parameter(Mandatory)]
        [string] $Filter,

        [Parameter(Mandatory)]
        [string] $Scope,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Name,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [byte[]] $Cookie,

        [int] $SecurityDescriptorFlags = 0
    )

    $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
        -ArgumentList @($SearchBase, $Filter,
        [System.DirectoryServices.Protocols.SearchScope]$Scope, $Name)
    $paging = New-Object -TypeName System.DirectoryServices.Protocols.PageResultRequestControl `
        -ArgumentList 1000
    $paging.Cookie = $Cookie
    [void]$request.Controls.Add($paging)
    if ($SecurityDescriptorFlags -gt 0) {
        $mask = [System.DirectoryServices.Protocols.SecurityMasks]$SecurityDescriptorFlags
        $sdFlags = New-Object `
            -TypeName System.DirectoryServices.Protocols.SecurityDescriptorFlagControl `
            -ArgumentList $mask
        [void]$request.Controls.Add($sdFlags)
    }
    return $request
}
