function Format-MtAnssiAdGhostDelegationTable {
    <#
    .SYNOPSIS
    Builds the markdown table of the accounts that delegate to names that nobody holds.

    .DESCRIPTION
    One row per account with its type, whether it is enabled and the targets that no account
    holds. The values come from the directory and are escaped by
    ConvertTo-MtAnssiAdMarkdownTable.

    .PARAMETER Account
    The accounts of Get-MtAnssiAdGhostAccount.

    .EXAMPLE
    Format-MtAnssiAdGhostDelegationTable -Account $found

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account
    )

    return ConvertTo-MtAnssiAdMarkdownTable -InputObject $Account -Column ([ordered]@{
            'Account'                  = { $_.Name }
            'Type'                     = { $_.Type }
            'Enabled'                  = {
                if ($null -eq $_.Enabled) { 'not read' } else { $_.Enabled }
            }
            'Targets that nobody holds' = { $_.Ghost }
        })
}
