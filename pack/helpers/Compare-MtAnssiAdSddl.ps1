function Compare-MtAnssiAdSddl {
    <#
    .SYNOPSIS
    Compares the DACL of two security descriptors in SDDL, entry by entry.

    .DESCRIPTION
    Reads both with ConvertFrom-MtAnssiAdSddl and compares the entries by their key, so that the
    order of the entries, the order of the rights, aliases, case and the SACL do not count.
    An entry that is repeated is counted each time. Returns IsSame, Added (the entries of the
    actual descriptor that the expected one does not have, as written in the actual one),
    Removed (the entries of the expected one that the actual one lacks, as written in the
    expected one) and FlagChanged (the protection flags differ). Throws when a descriptor cannot
    be read.

    .PARAMETER Actual
    The descriptor that was read.

    .PARAMETER Expected
    The descriptor to compare it with.

    .EXAMPLE
    Compare-MtAnssiAdSddl -Actual $read -Expected $default

    Returns the entries that were added and removed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Actual,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Expected
    )

    $have = ConvertFrom-MtAnssiAdSddl -Sddl $Actual
    $want = ConvertFrom-MtAnssiAdSddl -Sddl $Expected
    $missing = [System.Collections.Generic.List[object]]::new($want.Entry)
    $added = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $have.Entry) {
        $index = -1
        for ($i = 0; $i -lt $missing.Count -and $index -lt 0; $i++) {
            if ($missing[$i].Key -eq $entry.Key) { $index = $i }
        }
        if ($index -ge 0) { $missing.RemoveAt($index) } else { $added.Add($entry.Text) }
    }
    $flagChanged = ($have.Flag -join ',') -ne ($want.Flag -join ',')
    return [pscustomobject]@{
        IsSame      = $added.Count -eq 0 -and $missing.Count -eq 0 -and -not $flagChanged
        Added       = [string[]]$added.ToArray()
        Removed     = [string[]]@($missing | ForEach-Object Text)
        FlagChanged = $flagChanged
    }
}
