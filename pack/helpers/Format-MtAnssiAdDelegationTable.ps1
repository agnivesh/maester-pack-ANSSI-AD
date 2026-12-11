function Format-MtAnssiAdDelegationTable {
    <#
    .SYNOPSIS
    Writes the result table of ANSSI-AD-008 and ANSSI-AD-010.

    .DESCRIPTION
    One row per account of Get-MtAnssiAdPrivilegedDelegation, sorted by name, with its type,
    enabled state, protocol transition and privileged targets. Every cell is escaped by
    ConvertTo-MtAnssiAdMarkdownTable; a value that was not read shows empty.

    .PARAMETER Account
    The accounts returned by Get-MtAnssiAdPrivilegedDelegation.

    .EXAMPLE
    Format-MtAnssiAdDelegationTable -Account $findings

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account
    )

    return ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($Account | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'             = { $_.Name }
            'Type'                = { $_.Type }
            'Enabled'             = { $_.Enabled }
            'Protocol transition' = { $_.ProtocolTransition }
            'Privileged targets'  = { @($_.Target) -join ', ' }
        })
}
