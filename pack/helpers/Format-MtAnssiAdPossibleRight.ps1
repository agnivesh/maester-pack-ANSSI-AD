function Format-MtAnssiAdPossibleRight {
    <#
    .SYNOPSIS
    Builds the table of the rights that may be legitimate, each with the reason of the doubt.

    .DESCRIPTION
    Shows up to 20 rights and then their number. The first right of every trustee comes before
    the second of any, the most severe first, so that one trustee with many rights cannot push
    another off the table.

    .PARAMETER Row
    The rights, each with Entry (the row of Get-MtAnssiAdAceControl) and Why.

    .PARAMETER Principal
    The collected users, computers and groups, which name the trustees.

    .EXAMPLE
    Format-MtAnssiAdPossibleRight -Row $possible -Principal $context.Principal

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = Get-MtAnssiAdTrusteeName -Principal $Principal
    $seen = @{}
    $view = foreach ($item in ($Row | Sort-Object -Property { $_.Entry.Level } -Stable)) {
        $sid = [string]$item.Entry.Sid
        $seen[$sid]++
        [PSCustomObject]@{
            Entry = $item.Entry; Why = $item.Why; Turn = $seen[$sid]
            Trustee = @($name[$sid], $sid).Where({ $_ }, 'First')[0]
        }
    }
    $sorted = @($view | Sort-Object -Property Turn, { $_.Entry.Level }, Trustee -Stable)
    return ConvertTo-MtAnssiAdMarkdownTable -InputObject $sorted -MaxRow 20 `
        -DomainSource { $_.Entry.DistinguishedName } -Column ([ordered]@{
            'Object'   = { Get-MtAnssiAdDnRelative -DistinguishedName $_.Entry.DistinguishedName }
            'Trustee'  = { $_.Trustee }
            'Right'    = { $_.Entry.Control }
            'Severity' = { Get-MtAnssiAdSeverity -Grade $_.Entry.Level }
            'Doubt'    = { $_.Why }
        })
}
