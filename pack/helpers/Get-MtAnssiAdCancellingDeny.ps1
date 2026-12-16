function Get-MtAnssiAdCancellingDeny {
    <#
    .SYNOPSIS
    Returns the first earlier deny entry that takes a right away from an allow entry.

    .DESCRIPTION
    A deny entry cancels the right when it holds for the trustee of the allow entry
    (Get-MtAnssiAdDenyScope), when its mask covers every bit of the right, and when its object
    type is empty or the same as the allow entry's. For a property write (0x20), the object type
    may also be one that stands above the attribute (MS-ADTS 5.1.3.3.3): the class of the object,
    which stands for all its properties, or the property set of the attribute
    (Get-MtAnssiAdAttributeSet). The opposite does not hold: a deny on one attribute leaves the
    rest of a set. When the allow entry is on a property set instead, a deny on the attribute the
    rule checks (AttributeGuid, given by the caller) does cancel it for that rule: that deny
    leaves the rest of the set writable, but not that attribute. Returns that deny entry, or
    nothing.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries that come before it in the DACL and apply to the object.

    .PARAMETER Bit
    The access mask bits of the right.

    .PARAMETER ClassGuid
    The schemaIDGUID of the class of the object, empty when it is not known.

    .PARAMETER AttributeGuid
    The attribute the matched rule checks, when the allow entry is on its property set. Empty
    otherwise.

    .EXAMPLE
    Get-MtAnssiAdCancellingDeny -Ace $ace -Deny $deny -Bit 0x40000

    Returns a deny of WRITE_DAC for Everyone placed before the allow entry, if there is one.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowEmptyCollection()]
        [object[]] $Deny = @(),

        [Parameter(Mandatory)]
        [uint32] $Bit,

        [string] $ClassGuid = '',

        [AllowEmptyString()]
        [string] $AttributeGuid = ''
    )

    $denySid = Get-MtAnssiAdDenyScope -Sid $Ace.Sid
    $type = @('', $Ace.ObjectType)
    if ($Bit -eq 0x20) {
        $above = @($ClassGuid, (Get-MtAnssiAdAttributeSet -AttributeGuid $Ace.ObjectType))
        $type += @($above | Where-Object { $_ })
        if ($AttributeGuid) { $type += $AttributeGuid }
    }
    foreach ($entry in $Deny) {
        if ($entry.Sid -in $denySid -and $entry.ObjectType -in $type -and
            ($entry.Mask -band $Bit) -eq $Bit) {
            return $entry
        }
    }
}
