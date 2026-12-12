function Add-MtAnssiAdDirectoryEntry {
    <#
    .SYNOPSIS
    Adds one entry to the index of Get-MtAnssiAdDirectoryIndex.

    .DESCRIPTION
    Files the entry under its distinguished name and its SID, and for a user or computer under
    the SID of its primary group, or in UnknownPrimaryGroup when the primary group was not read. A
    group without a SID is also filed in NoSidGroup.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .PARAMETER Entry
    The entry of New-MtAnssiAdDirectoryEntry.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Add-MtAnssiAdDirectoryEntry -Index $index -Entry $entry -DomainSid $sid

    Changes the index; returns nothing.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Index,

        [Parameter(Mandatory)]
        [object] $Entry,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $Index.ByDn[[string]$Entry.Item.DistinguishedName] = $Entry
    if ($Entry.Sid) { $Index.BySid[$Entry.Sid] = $Entry }
    if ($Entry.Kind -eq 'Group') {
        if (-not $Entry.Sid) { $Index.NoSidGroup.Add($Entry) }
        return
    }

    $groupId = 0
    if (-not [int]::TryParse([string]$Entry.PrimaryGroupId, [ref]$groupId)) {
        $Index.UnknownPrimaryGroup.Add($Entry)
        return
    }
    $groupSid = "$DomainSid-$groupId"
    if (-not $Index.ByPrimaryGroup.ContainsKey($groupSid)) {
        $Index.ByPrimaryGroup[$groupSid] = [System.Collections.Generic.List[object]]::new()
    }
    $Index.ByPrimaryGroup[$groupSid].Add($Entry)
}
