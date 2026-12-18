function Format-MtAnssiAdFutureDateTable {
    <#
    .SYNOPSIS
    Builds the markdown table of the objects dated in the future.

    .DESCRIPTION
    One row per object with its name, the date or dates that are after the limit, and both dates
    to the second in UTC. The values come from the directory and are escaped by
    ConvertTo-MtAnssiAdMarkdownTable.

    .PARAMETER Object
    The objects of Get-MtAnssiAdFutureDateObject.

    .EXAMPLE
    Format-MtAnssiAdFutureDateTable -Object $found

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Object
    )

    $format = 'yyyy-MM-dd HH:mm:ss'
    return ConvertTo-MtAnssiAdMarkdownTable -InputObject $Object -Column ([ordered]@{
            'Object'               = { $_.Name }
            'Date after the limit' = { $_.Which }
            'whenCreated (UTC)'    = {
                if ($_.Created) { $_.Created.ToString($format, [cultureinfo]::InvariantCulture) }
            }
            'whenChanged (UTC)'    = {
                if ($_.Changed) { $_.Changed.ToString($format, [cultureinfo]::InvariantCulture) }
            }
        })
}
