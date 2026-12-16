function Format-MtAnssiAdAceControlTable {
    <#
    .SYNOPSIS
    Renders the dangerous rights found by Get-MtAnssiAdAceControl as a markdown table.

    .DESCRIPTION
    One line per right, the most severe first, then by object and trustee name. The object is
    shown by its distinguished name without the domain, since objects can share a name, followed
    by the DisplayName of the row in parentheses when a caller gave one. The trustee is
    shown by its name (Get-MtAnssiAdTrusteeName), or by its SID when it is not known (for example
    a deleted account or a principal of another domain). The table is capped
    by ConvertTo-MtAnssiAdMarkdownTable. When a trustee is an Exchange group, the note of
    Get-MtAnssiAdExchangeNote follows the table after a blank line.

    .PARAMETER Row
    The rows of Get-MtAnssiAdAceControl.

    .PARAMETER Principal
    The collected users, computers and groups, used to name the trustees.

    .EXAMPLE
    Format-MtAnssiAdAceControlTable -Row $rows -Principal @($adState.Users + $adState.Groups)

    Returns a table with the Domain, Object, Trustee, Right, Severity and Inherited columns,
    plus Published by or Applies to when a row carries them (certificate templates and GPOs).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = Get-MtAnssiAdTrusteeName -Principal $Principal

    $view = foreach ($entry in $Row) {
        $sid = [string]$entry.Sid
        $trustee = @($name[$sid], $sid).Where({ $_ }, 'First')[0]
        $object = Get-MtAnssiAdDnRelative -DistinguishedName $entry.DistinguishedName
        if ($entry.DisplayName) { $object += " ($($entry.DisplayName))" }
        [PSCustomObject]@{ Entry = $entry; Object = $object; Trustee = $trustee }
    }
    $sorted = @($view | Sort-Object -Property { $_.Entry.Level }, Object, Trustee)
    $columns = [ordered]@{
        'Object'    = { $_.Object }
        'Trustee'   = { $_.Trustee }
        'Right'     = { $_.Entry.Control }
        'Severity'  = { Get-MtAnssiAdSeverity -Grade $_.Entry.Level }
        'Inherited' = { if ($_.Entry.IsInherited) { 'Yes' } else { 'No' } }
    }
    if (@($sorted.Entry.PublishedBy | Where-Object { $_ }).Count -gt 0) {
        $columns['Published by'] = { $_.Entry.PublishedBy }
    }
    if (@($sorted.Entry.AppliesTo | Where-Object { $_ }).Count -gt 0) {
        $columns['Applies to'] = {
            @($_.Entry.AppliesTo | ForEach-Object {
                    Get-MtAnssiAdDnRelative -DistinguishedName ([string]$_) }) -join ', '
        }
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $sorted `
        -DomainSource { $_.Entry.DistinguishedName } -Column $columns
    $note = Get-MtAnssiAdExchangeNote -Trustee @($view.Trustee)
    if (-not $note) { return $table }
    return "$table`n$note"
}
