function Get-MtAnssiAdAnonymousReadRight {
    <#
    .SYNOPSIS
    Lists the rights to read that the DACL of an object grants to Anonymous Logon.

    .DESCRIPTION
    Goes through the entries in order and returns one row per allow entry of S-1-5-7 that grants
    one of these rights: read attributes (0x10), list contents (0x4), list object (0x80) or
    extended rights (0x100), or a generic right that holds one of them. The right to read only
    the permissions is left out, and so is what an earlier deny entry of S-1-5-7 takes away
    (Get-MtAnssiAdDeniedReadMask). Each row has Right, LimitedTo (the GUID of the attribute,
    property set or extended right, or empty), AppliesTo (the object, the objects below, or both)
    and IsInherited.

    A missing access list (NULL DACL) lets everybody do everything, without an account too. It
    arrives as generic all for Everyone (Get-MtAnssiAdSecurityDescriptorAce), a mask that the
    directory never stores in an entry, and is returned as a row that says so.

    .PARAMETER Ace
    The entries of the DACL, as Get-MtAnssiAdSecurityDescriptorAce returns them.

    .EXAMPLE
    Get-MtAnssiAdAnonymousReadRight -Ace $object.Ace

    Returns nothing when Anonymous Logon may read nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    $right = [ordered]@{
        'Read attributes' = 0x10; 'List contents' = 0x4; 'List object' = 0x80
        'Extended rights' = 0x100
    }
    $place = '', 'This object', 'Objects below', 'This object, Objects below'
    $deny = [System.Collections.Generic.List[object]]::new()
    $anonymous = @($Ace | Where-Object {
            $_.Sid -eq 'S-1-5-7' -or ($_.Sid -eq 'S-1-1-0' -and $_.Mask -eq 0x10000000) })
    foreach ($entry in $anonymous) {
        if ($entry.Type -eq 'Deny') { $deny.Add($entry) }
        if ($entry.Type -ne 'Allow') { continue }
        $mask = Get-MtAnssiAdAceReadMask -Ace $entry
        $denied = Get-MtAnssiAdDeniedReadMask -Ace $entry -Deny $deny.ToArray()
        $here = $mask.Here -band (-bnot $denied.Here)
        $below = $mask.Below -band (-bnot $denied.Below)
        $both = $here -bor $below
        if ($both -eq 0) { continue }
        [pscustomobject]@{
            Right       = if ($entry.Sid -eq 'S-1-1-0') {
                'Everything, as the object has no access list'
            } else {
                @($right.Keys | Where-Object { $both -band $right[$_] }) -join ', '
            }
            LimitedTo   = [string]$entry.ObjectType
            AppliesTo   = $place[[int]($here -ne 0) + 2 * [int]($below -ne 0)]
            IsInherited = $entry.IsInherited
        }
    }
}
