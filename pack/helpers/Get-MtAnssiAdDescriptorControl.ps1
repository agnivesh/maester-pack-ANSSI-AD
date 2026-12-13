function Get-MtAnssiAdDescriptorControl {
    <#
    .SYNOPSIS
    Checks the header of a security descriptor and returns its control flags.

    .DESCRIPTION
    The header of a self-relative security descriptor (MS-DTYP 2.4.6) has 20 bytes: the
    revision, which is 1, a reserved byte, the control flags and four offsets. The
    self-relative flag (SR, 0x8000) says that the offsets count from the start of the bytes.
    Throws when the bytes are fewer than the header, the revision is not 1 or the flag is
    clear: the offsets then mean nothing, and an owner or a DACL read through them would be wrong.

    .PARAMETER Descriptor
    The bytes of the security descriptor.

    .EXAMPLE
    Get-MtAnssiAdDescriptorControl -Descriptor $bytes

    Returns, for example, 0x8004: self-relative, with a DACL.
    #>
    [CmdletBinding()]
    [OutputType([uint16])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Descriptor
    )

    if ($Descriptor.Length -lt 20) {
        throw "The security descriptor has $($Descriptor.Length) bytes, fewer than its header."
    }
    if ($Descriptor[0] -ne 1) {
        throw "The security descriptor has revision $($Descriptor[0]), not 1."
    }
    $control = [BitConverter]::ToUInt16($Descriptor, 2)
    if (($control -band 0x8000) -eq 0) {
        throw 'The security descriptor is not self-relative: its offsets cannot be read.'
    }
    return $control
}
