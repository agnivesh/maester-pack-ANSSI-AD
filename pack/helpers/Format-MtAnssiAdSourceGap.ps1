function Format-MtAnssiAdSourceGap {
    <#
    .SYNOPSIS
    Writes the sentences that name the objects only one of the two sources found.

    .DESCRIPTION
    Maester and the pack can read as different identities, so one can find an object that the
    other misses. Says which source missed how many objects, with the names of the first ten,
    escaped for markdown. Returns an empty string when both found the same objects.

    .PARAMETER Kind
    What the objects are, in the plural, such as 'read-only domain controllers'.

    .PARAMETER OnlyPack
    The names of the objects that only the pack's own search found.

    .PARAMETER OnlyMaester
    The names of the objects that only Maester found.

    .EXAMPLE
    Format-MtAnssiAdSourceGap -Kind 'krbtgt_ accounts' -OnlyPack 'krbtgt_7' -OnlyMaester @()

    Returns a sentence that starts with Only the pack's own search, not Maester, found 1.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Kind,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $OnlyPack,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $OnlyMaester
    )

    $shown = 10
    $sentences = foreach ($side in @(
            @{ Text = "Only the pack's own search, not Maester, found"; Name = $OnlyPack }
            @{ Text = "Only Maester, not the pack's own search, found"; Name = $OnlyMaester })) {
        $names = $side.Name
        if ($null -eq $names -or $names.Count -eq 0) { continue }
        $list = @($names | Select-Object -First $shown | ForEach-Object { Get-MtSafeMarkdown $_ })
        $more = if ($names.Count -gt $shown) { " and $($names.Count - $shown) more" } else { '' }
        "$($side.Text) $($names.Count) ${Kind}: $($list -join ', ')$more."
    }
    return @($sentences) -join ' '
}
