function ConvertTo-MtAnssiAdGuidFilter {
    <#
    .SYNOPSIS
    Writes GUIDs as the terms of an LDAP filter on objectGUID.

    .DESCRIPTION
    The directory compares objectGUID as bytes, so each term gives the 16 bytes of the GUID, in
    the order the directory stores them, every byte escaped as \xx (RFC 4515):
    (objectGUID=\01\02...). Every byte is escaped, so the value cannot change the filter around
    it. Throws when a value is not a GUID.

    .PARAMETER Guid
    The GUIDs as text.

    .EXAMPLE
    "(|$(ConvertTo-MtAnssiAdGuidFilter -Guid $ids))"
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Guid
    )

    $terms = foreach ($id in $Guid) {
        $escaped = foreach ($byte in ([guid]$id).ToByteArray()) { '\{0:x2}' -f $byte }
        "(objectGUID=$($escaped -join ''))"
    }
    return $terms -join ''
}
