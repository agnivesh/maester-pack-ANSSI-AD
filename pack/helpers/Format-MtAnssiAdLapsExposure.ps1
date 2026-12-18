function Format-MtAnssiAdLapsExposure {
    <#
    .SYNOPSIS
    Writes the sentences and the table for LAPS password attributes without the confidential bit.

    .DESCRIPTION
    Returns Text, the sentences that say how many attributes lack the bit and what a reader
    gets from them (the password itself for a clear-text attribute, encrypted data when all are
    encrypted), and Table, a markdown table of the attributes with their search flags.

    .PARAMETER Exposed
    The exposed rows of Get-MtAnssiAdLapsAttributeFinding.

    .EXAMPLE
    Format-MtAnssiAdLapsExposure -Exposed $judged.Exposed

    Returns Text and Table.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object[]] $Exposed
    )

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $Exposed -Column ([ordered]@{
            'Attribute'    = { $_.Name }
            'Search flags' = { $_.SearchFlags }
            'Holds'        = { $_.Kind }
        })
    $holds = if (@($Exposed | Where-Object Kind -EQ 'clear text').Count -gt 0) {
        'The clear-text attributes expose the local administrator password itself.'
    } else {
        'These attributes hold encrypted data: a reader gets the encrypted value, which ' +
        'only an authorized decryptor can open.'
    }
    $head = "Found $($Exposed.Count) LAPS password attribute(s) without the confidential " +
        'bit (0x80) in searchFlags. Whoever can read a computer object can read them.'
    return [pscustomobject]@{ Text = "$head $holds"; Table = $table }
}
