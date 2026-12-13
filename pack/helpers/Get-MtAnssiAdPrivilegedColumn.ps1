function Get-MtAnssiAdPrivilegedColumn {
    <#
    .SYNOPSIS
    Returns the columns of the result table of a check of the privileged accounts.

    .DESCRIPTION
    Account, Type and Enabled come first, then the columns of the check, then the privileged
    groups that reach the account.

    .PARAMETER Column
    The columns of the check, as for ConvertTo-MtAnssiAdMarkdownTable.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedColumn -Column ([ordered]@{ 'Password last set' = { ... } })

    Returns the ordered columns.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [System.Collections.IDictionary] $Column = [ordered]@{}
    )

    $all = [ordered]@{
        'Account' = { $_.Item.SamAccountName }
        'Type'    = { $_.Kind }
        'Enabled' = { $_.Item.Enabled }
    }
    foreach ($name in $Column.Keys) { $all[$name] = $Column[$name] }
    $all['Privileged through'] = { $_.Group -join ', ' }
    return $all
}
