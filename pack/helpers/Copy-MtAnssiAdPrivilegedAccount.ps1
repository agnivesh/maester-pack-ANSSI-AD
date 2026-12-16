function Copy-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Copies the result of Get-MtAnssiAdPrivilegedAccount so a caller cannot change the kept result.

    .DESCRIPTION
    The copy is shallow: its scalar fields and arrays are its own, and its tables (MemberMap,
    PrimaryGroup, HiddenCount, NoMember and the hashtables and lists of Index) are new tables
    holding the same entries. A caller that replaces Gap, Complete, MemberMap or an index table,
    or that adds an entry to Index, does not change the object it was copied from. The entries of
    Index, and the accounts in Account, are shared: no helper changes an entry it did not create,
    except to fill the SID that only the pack read (Add-MtAnssiAdPackReadGroup), the same answer
    for the same connection on every call.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, or $null.

    .EXAMPLE
    $copy = Copy-MtAnssiAdPrivilegedAccount -Privileged $privileged

    Returns a copy of $privileged; $null when $privileged is $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Privileged
    )

    if ($null -eq $Privileged) { return $null }
    $copy = $Privileged.PSObject.Copy()
    foreach ($name in 'MemberMap', 'PrimaryGroup', 'HiddenCount') {
        if ($copy.$name -is [System.Collections.IDictionary]) { $copy.$name = $copy.$name.Clone() }
    }
    if ($copy.NoMember -is [System.Collections.Generic.HashSet[string]]) {
        $copy.NoMember = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@($copy.NoMember), [System.StringComparer]::OrdinalIgnoreCase)
    }
    foreach ($name in 'Account', 'Group', 'Gap', 'Unresolved', 'KeyAdmin') {
        if ($null -ne $copy.$name) { $copy.$name = @($copy.$name) }
    }
    if ($null -ne $copy.Index) {
        $index = @{}
        foreach ($key in @($copy.Index.Keys)) {
            $value = $copy.Index[$key]
            if ($value -is [System.Collections.IDictionary]) {
                $index[$key] = $value.Clone()
                if ($key -eq 'ByPrimaryGroup') {
                    foreach ($groupSid in @($index[$key].Keys)) {
                        $list = [System.Collections.Generic.List[object]]::new()
                        foreach ($entry in $value[$groupSid]) { $list.Add($entry) }
                        $index[$key][$groupSid] = $list
                    }
                }
            } elseif ($value -is [System.Collections.Generic.List[object]]) {
                $index[$key] = [System.Collections.Generic.List[object]]::new($value)
            } else {
                $index[$key] = $value
            }
        }
        $copy.Index = $index
    }
    return $copy
}
