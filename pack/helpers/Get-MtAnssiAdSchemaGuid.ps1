function Get-MtAnssiAdSchemaGuid {
    <#
    .SYNOPSIS
    Returns the schemaIDGUID of a class or attribute of the rows that the pack read.

    .DESCRIPTION
    Finds the row whose lDAPDisplayName is the name, without regard to case, and turns its
    schemaIDGUID bytes into the text of a GUID in lower case. Returns an empty string when there is
    no such row or its schemaIDGUID is missing or not 16 bytes long.

    .PARAMETER Row
    The rows of Read-MtAnssiAdObject with lDAPDisplayName and schemaIDGUID (as bytes).

    .PARAMETER Name
    The ldapDisplayName.

    .EXAMPLE
    Get-MtAnssiAdSchemaGuid -Row $rows -Name 'msDS-DelegatedMSAState'

    Returns the GUID of the attribute.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $found = @($Row | Where-Object {
            [string]@($_.Attribute['lDAPDisplayName'])[0] -eq $Name })
    if ($found.Count -eq 0) { return '' }
    $bytes = @($found[0].Attribute['schemaIDGUID'])[0]
    if ($bytes -isnot [byte[]] -or $bytes.Length -ne 16) { return '' }
    return ([guid]::new($bytes)).ToString()
}
