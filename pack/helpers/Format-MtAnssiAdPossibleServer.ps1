function Format-MtAnssiAdPossibleServer {
    <#
    .SYNOPSIS
    Writes the table of all the computers that may be stale servers.

    .DESCRIPTION
    These computers do not prevent a pass, so the result must show every one: whoever may create
    computer accounts could otherwise push a real server out of a short list. Returns a heading
    line and the table, to put after the text and the findings, or an empty text when there are
    none. The computers without a date come first, then the oldest.

    .PARAMETER Stale
    The computers, as in Stale of Get-MtAnssiAdStaleComputer, with Computer and Date.

    .PARAMETER DateHeader
    The header of the date column.

    .EXAMPLE
    Format-MtAnssiAdPossibleServer -Stale $possible -DateHeader 'Last logon'

    Returns the heading and one row for each computer, with its date and its enabled state.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Stale,

        [Parameter(Mandatory)]
        [string] $DateHeader
    )

    if ($Stale.Count -eq 0) { return '' }
    # 10000 is the most the table can show; it says so when there are more.
    $table = ConvertTo-MtAnssiAdMarkdownTable -MaxRow 10000 `
        -InputObject @($Stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Computer'  = {
                $_.Computer | ForEach-Object {
                    @($_.SamAccountName, $_.Name, $_.DistinguishedName).Where({ $_ }, 'First')
                }
            }
            $DateHeader = { Format-MtAnssiAdDate $_.Date -NullText 'Never or not read' }
            'Enabled'   = { if ($null -eq $_.Computer.Enabled) { 'Not read' } else { 'Yes' } }
        })
    return "`n`nComputers that may be servers:`n`n$table"
}
