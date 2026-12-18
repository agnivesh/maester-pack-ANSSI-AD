function ConvertTo-MtAnssiAdRootPermission {
    <#
    .SYNOPSIS
    Returns objects with only the entries that decide who holds extended rights on them.

    .DESCRIPTION
    ANSSI-AD-086 judges rights on the naming context roots themselves, not on the objects below.
    Returns a copy of each object of Read-MtAnssiAdPermission, whose entries are changed so that
    Get-MtAnssiAdUntrustedRight judges the object alone:

    - entries that only objects below inherit are left out, and the others no longer inherit, so
      a deny entry on the object is enough;
    - the generic bit for full control (0x10000000) becomes the bit of an extended right (0x100),
      in allow and in deny entries;
    - an allow entry is left out when deny entries in front of it take away every right of
      ObjectType, so that an entry for all extended rights counts only while one is left.

    The objects given are not changed. An object whose entries were not read is returned as it is.

    .PARAMETER Object
    The objects, as Read-MtAnssiAdPermission returns them.

    .PARAMETER ObjectType
    The GUIDs of the extended rights that the check looks for.

    .EXAMPLE
    ConvertTo-MtAnssiAdRootPermission -Object $read.Object -ObjectType $guids

    Returns the objects to give to Get-MtAnssiAdUntrustedRight.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [Parameter(Mandatory)] [string[]] $ObjectType
    )

    foreach ($item in $Object) {
        $copy = $item.PSObject.Copy()
        if ($null -eq $item.Ace) { $copy; continue }
        $entries = [System.Collections.Generic.List[object]]::new()
        $deny = [System.Collections.Generic.List[object]]::new()
        foreach ($ace in @($item.Ace | Where-Object { -not $_.InheritOnly })) {
            $entry = $ace.PSObject.Copy()
            $entry.Inherits = $false
            if ($entry.Mask -band 0x10000000) {
                $entry.Mask = [uint32](($entry.Mask - 0x10000000) -bor 0x100)
            }
            if ($entry.Type -eq 'Deny') { $deny.Add($entry) }
            $isDenied = Test-MtAnssiAdEveryRightDenied -Sid $entry.Sid -Deny $deny.ToArray() `
                -ObjectType $ObjectType
            if ($entry.Type -eq 'Allow' -and $isDenied) { continue }
            $entries.Add($entry)
        }
        $copy.Ace = $entries.ToArray()
        $copy
    }
}

function Test-MtAnssiAdEveryRightDenied {
    <#
    .SYNOPSIS
    Tells whether deny entries take every given extended right away from a principal.

    .DESCRIPTION
    Judges each right on its own with Get-MtAnssiAdCancellingDeny: a deny entry for the right or
    for all extended rights, for the principal or for a group that always holds it, is enough.

    .PARAMETER Sid
    The SID of the principal.

    .PARAMETER Deny
    The deny entries in front of the allow entry.

    .PARAMETER ObjectType
    The GUIDs of the extended rights.

    .EXAMPLE
    Test-MtAnssiAdEveryRightDenied -Sid $ace.Sid -Deny $deny -ObjectType $guids

    Returns $false when one right is left.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Sid,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [string[]] $ObjectType
    )

    foreach ($type in $ObjectType) {
        $right = [pscustomobject]@{ Sid = $Sid; ObjectType = $type }
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $right -Deny $Deny -Bit 0x100)) {
            return $false
        }
    }
    return $true
}
