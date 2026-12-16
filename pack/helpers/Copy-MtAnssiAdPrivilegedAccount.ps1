function Copy-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Copies the result of Get-MtAnssiAdPrivilegedAccount so a caller cannot change the kept result.

    .DESCRIPTION
    The copy is shallow except for the entries of Index: its scalar fields and arrays are its
    own, its tables (MemberMap, PrimaryGroup, HiddenCount, NoMember and the hashtables and lists
    of Index) are new tables, and each index entry is copied once and re-pointed to from ByDn,
    BySid, ByPrimaryGroup, UnknownPrimaryGroup and NoSidGroup, so the tables of a copy stay
    consistent with each other. A caller that replaces Gap, Complete, MemberMap or an index
    table, adds an entry to Index, or fills the SID of an entry it copied
    (Add-MtAnssiAdPackReadGroup), does not change the object it was copied from. The accounts
    in Account, and the Item of each entry, are shared.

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
        $entryByItemDn = @{}
        function Copy-IndexEntry {
            param($Entry)
            $itemDn = [string]$Entry.Item.DistinguishedName
            if (-not $itemDn -or $entryByItemDn.ContainsKey($itemDn)) {
                return $entryByItemDn[$itemDn]
            }
            $entryByItemDn[$itemDn] = $Entry.PSObject.Copy()
            $entryByItemDn[$itemDn]
        }
        $index = @{}
        foreach ($key in @($copy.Index.Keys)) {
            $value = $copy.Index[$key]
            if ($value -is [System.Collections.IDictionary]) {
                $table = @{}
                foreach ($entryKey in @($value.Keys)) {
                    if ($key -eq 'ByPrimaryGroup') {
                        $list = [System.Collections.Generic.List[object]]::new()
                        foreach ($entry in $value[$entryKey]) { $list.Add((Copy-IndexEntry $entry)) }
                        $table[$entryKey] = $list
                    } else {
                        $table[$entryKey] = Copy-IndexEntry $value[$entryKey]
                    }
                }
                $index[$key] = $table
            } elseif ($value -is [System.Collections.Generic.List[object]]) {
                $list = [System.Collections.Generic.List[object]]::new()
                foreach ($entry in $value) { $list.Add((Copy-IndexEntry $entry)) }
                $index[$key] = $list
            } else {
                $index[$key] = $value
            }
        }
        $copy.Index = $index
    }
    return $copy
}
