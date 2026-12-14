function Format-MtAnssiAdObjectName {
    <#
    .SYNOPSIS
    Writes the names of accounts that a check could not judge, at most ten of them.

    .DESCRIPTION
    Whoever owns an account can hide a value of it and so keep a check from passing: the result
    must name it. Takes the accounts as Maester or the pack read them and returns their names in
    the form of Format-MtAnssiAdAccountList, sorted, escaped for markdown, and 'and N more'
    beyond ten. An account without a name is given by its distinguished name.

    .PARAMETER InputObject
    The accounts, with SamAccountName, Name or DistinguishedName.

    .EXAMPLE
    Format-MtAnssiAdObjectName -InputObject $unread

    Returns 'SRV1$, SRV2$'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]] $InputObject
    )

    $wrapped = foreach ($item in $InputObject) { [pscustomobject]@{ Item = $item } }
    return Format-MtAnssiAdAccountList -Account @($wrapped)
}
