function Format-MtAnssiAdLapsExposure {
    <#
    .SYNOPSIS
    Writes the sentences and the table for LAPS password attributes without the confidential bit.

    .DESCRIPTION
    Returns Text, the sentences that say how many attributes lack the bit and what a reader
    gets from them (the password itself for a clear-text attribute, encrypted data when all are
    encrypted), Table, a markdown table of the attributes with their search flags, and Severity:
    High when a clear-text attribute lacks the bit, Medium when only encrypted ones do.

    .PARAMETER Exposed
    The exposed rows of Get-MtAnssiAdLapsAttributeFinding.

    .EXAMPLE
    Format-MtAnssiAdLapsExposure -Exposed $judged.Exposed

    Returns Text, Table and Severity.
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
    $clear = @($Exposed | Where-Object Kind -EQ 'clear text').Count -gt 0
    $holds = if ($clear) {
        'The clear-text attributes expose the local administrator password itself.'
    } else {
        'These attributes hold encrypted data: a reader gets the encrypted value, which ' +
        'only an authorized decryptor can open.'
    }
    $base = @($Exposed | Where-Object { $_.PSObject.Properties['Base'] }).Count
    $baseNote = if ($base -gt 0) {
        " $base of them are base schema attributes (systemFlags 0x10), where an administrator " +
        'cannot set the bit: the attribute is exposed whether the directory ignores the bit ' +
        'or not.'
    }
    $head = "Found $($Exposed.Count) LAPS password attribute(s) without the confidential " +
        'bit (0x80) in searchFlags. Whoever can read a computer object can read them.'
    $severity = if ($clear) { 'High' } else { 'Medium' }
    return [pscustomobject]@{ Text = "$head $holds$baseNote"; Table = $table; Severity = $severity }
}
