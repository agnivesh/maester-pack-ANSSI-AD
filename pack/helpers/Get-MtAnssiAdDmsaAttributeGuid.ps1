function Get-MtAnssiAdDmsaAttributeGuid {
    <#
    .SYNOPSIS
    Reads the GUIDs of the two attributes that make a dMSA the successor of an account.

    .DESCRIPTION
    Returns LinkGuid (msDS-ManagedAccountPrecededByLink), StateGuid (msDS-DelegatedMSAState) and
    Gap, a sentence for each attribute that the schema rows do not hold: writing it is then not
    judged.

    .PARAMETER Row
    The rows of the schema with lDAPDisplayName and schemaIDGUID (as bytes).

    .EXAMPLE
    Get-MtAnssiAdDmsaAttributeGuid -Row $rows

    Returns the two GUIDs and the gaps.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $result = [pscustomobject]@{ LinkGuid = ''; StateGuid = ''; Gap = @() }
    $name = [ordered]@{
        LinkGuid  = 'msDS-ManagedAccountPrecededByLink'
        StateGuid = 'msDS-DelegatedMSAState'
    }
    foreach ($key in $name.Keys) {
        $result.$key = Get-MtAnssiAdSchemaGuid -Row $Row -Name $name[$key]
        if (-not $result.$key) {
            $result.Gap += "The attribute $($name[$key]) was not found in the schema, so " +
            'writing it is not judged.'
        }
    }
    return $result
}
