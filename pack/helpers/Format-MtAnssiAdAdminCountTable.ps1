function Format-MtAnssiAdAdminCountTable {
    <#
    .SYNOPSIS
    Builds the markdown table of the accounts reported by the adminCount check.

    .DESCRIPTION
    One row per account, level 1 before level 3, then by name: type, account, enabled state,
    adminCount and ANSSI grade. The values come from the directory and are escaped by
    ConvertTo-MtAnssiAdMarkdownTable.

    .PARAMETER Finding
    The Finding of Select-MtAnssiAdAdminCountAccount.

    .EXAMPLE
    Format-MtAnssiAdAdminCountTable -Finding $split.Finding

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Finding
    )

    return ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($Finding | Sort-Object -Property Level, Name) -Column ([ordered]@{
            'Type'        = { $_.Type }
            'Account'     = { $_.Name }
            'Enabled'     = { $_.Enabled }
            'adminCount'  = { $_.AdminCount }
            'ANSSI grade' = { $_.Level }
        })
}
