function Get-MtAnssiAdDmsaSchemaReason {
    <#
    .SYNOPSIS
    Says why the schema does not settle whether, and where, a dMSA can be created.

    .DESCRIPTION
    Returns a sentence, or an empty string. Absent is not settled when an object of the schema
    hides its class, since it could be the class msDS-DelegatedManagedServiceAccount. Unknown
    means that a superclass of the class was not returned.

    .PARAMETER Status
    The Status of Get-MtAnssiAdDmsaParent.

    .PARAMETER Hidden
    How many objects of the schema hide their class.

    .EXAMPLE
    Get-MtAnssiAdDmsaSchemaReason -Status 'Unknown' -Hidden 0

    Returns the sentence about the missing superclass.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Status,
        [Parameter(Mandatory)] [int] $Hidden
    )

    if ($Status -eq 'Absent' -and $Hidden -gt 0) {
        return "$Hidden objects of the schema hide their class, and one of them could be the " +
        'class msDS-DelegatedManagedServiceAccount, so it cannot be said that the schema has none.'
    }
    if ($Status -eq 'Unknown') {
        return 'A superclass of the class msDS-DelegatedManagedServiceAccount was not returned, ' +
        'so where it can be created is not known.'
    }
    return ''
}
