function Search-MtAnssiAdObjectSecurity {
    <#
    .SYNOPSIS
    Reads the owner and the DACL of directory objects with the pack's own search.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap with the SD flags control set to owner, group and DACL (7, never the
    SACL), reads nTSecurityDescriptor as bytes with name, objectClass and the extra attributes
    asked, and returns each object through ConvertFrom-MtAnssiAdSecurityRow: an object whose
    descriptor was not returned or does not parse has Ace $null and a Problem. Throws when the
    search fails, so a caller never takes a failed read for a harmless DACL.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SearchBase
    The object to read, or the base of the search.

    .PARAMETER Scope
    Base (the default), OneLevel or Subtree.

    .PARAMETER Filter
    The LDAP filter; (objectClass=*) by default.

    .PARAMETER Attribute
    Extra attributes to read as text.

    .EXAMPLE
    Search-MtAnssiAdObjectSecurity -Evidence $adState.ProtocolEvidence -SearchBase $dn

    Returns the owner and DACL entries of that object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SearchBase,

        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Base',

        [string] $Filter = '(objectClass=*)',

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $SearchBase -Scope $Scope `
        -Filter $Filter -Attribute (@('name', 'objectClass') + $Attribute) `
        -BinaryAttribute 'nTSecurityDescriptor' -SecurityDescriptorFlags 7
    $objects = foreach ($row in $rows) { ConvertFrom-MtAnssiAdSecurityRow -Row $row }
    return @($objects)
}
