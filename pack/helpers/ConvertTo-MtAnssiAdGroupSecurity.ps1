function ConvertTo-MtAnssiAdGroupSecurity {
    <#
    .SYNOPSIS
    Completes the permissions of a known group that hides its class from the identity that read.

    .DESCRIPTION
    Which rights an entry gives depends on the class of the object, so the pack judges no object
    without one. For an object that is known to be a group by other means, reads the descriptor
    again as that of a group. An object with a class, or without a descriptor, is returned as it
    is. Use the result to look for rights only: the object that was read keeps its Problem, so
    that the check does not pass.

    .PARAMETER Object
    The objects, as Read-MtAnssiAdPermission returns them.

    .EXAMPLE
    ConvertTo-MtAnssiAdGroupSecurity -Object $read.Object

    Returns the objects with the entries of their DACL in Ace.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Object
    )

    foreach ($item in $Object) {
        if (@($item.ObjectClass).Count -gt 0 -or -not $item.OwnerSid) { $item; continue }
        $attribute = $item.Attribute.Clone()
        $attribute['objectClass'] = @('top', 'group')
        ConvertFrom-MtAnssiAdSecurityRow -Row ([pscustomobject]@{
                DistinguishedName = $item.DistinguishedName; Attribute = $attribute })
    }
}
