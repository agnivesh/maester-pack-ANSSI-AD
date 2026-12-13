function Get-MtAnssiAdCancellingDeny {
    <#
    .SYNOPSIS
    Returns the first earlier deny entry that takes a right away from an allow entry.

    .DESCRIPTION
    A deny entry cancels the right when it holds for the trustee of the allow entry
    (Get-MtAnssiAdDenyScope), when its mask covers every bit of the right, and when its object
    type is empty or the same as the allow entry's. For a property write (0x20), the object type
    may also be the class of the object, which stands for all its properties (MS-ADTS 5.1.3.3.3).
    Returns that deny entry, or nothing.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries that come before it in the DACL and apply to the object.

    .PARAMETER Bit
    The access mask bits of the right.

    .PARAMETER ClassGuid
    The schemaIDGUID of the class of the object, empty when it is not known.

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

        [string] $ClassGuid = ''
    )

    $denySid = Get-MtAnssiAdDenyScope -Sid $Ace.Sid
    $type = @('', $Ace.ObjectType)
    if ($ClassGuid -and $Bit -eq 0x20) { $type += $ClassGuid }
    foreach ($entry in $Deny) {
        if ($entry.Sid -in $denySid -and $entry.ObjectType -in $type -and
            ($entry.Mask -band $Bit) -eq $Bit) {
            return $entry
        }
    }
}
