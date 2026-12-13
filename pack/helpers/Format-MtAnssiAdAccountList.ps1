function Format-MtAnssiAdAccountList {
    <#
    .SYNOPSIS
    Writes the names of accounts as one line of text, at most ten of them.

    .DESCRIPTION
    Returns the sAMAccountName of the accounts (the name, or the distinguished name, of one that
    was read without it), sorted and escaped for markdown, joined with
    commas. Beyond ten it ends with the number of the others.

    .PARAMETER Account
    The privileged accounts.

    .EXAMPLE
    Format-MtAnssiAdAccountList -Account $accounts

    Returns 'alice, bob'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account
    )

    $names = @($Account | ForEach-Object {
            $item = $_.Item
            @($item.SamAccountName, $item.Name, $item.DistinguishedName).Where({ $_ }, 'First')
        } | Sort-Object)
    $shown = @($names | Select-Object -First 10 | ForEach-Object { Get-MtSafeMarkdown $_ })
    $text = $shown -join ', '
    if ($names.Count -gt 10) { $text += " and $($names.Count - 10) more" }
    return $text
}
