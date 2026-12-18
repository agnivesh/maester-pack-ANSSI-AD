function Get-MtAnssiAdDaclControl {
    <#
    .SYNOPSIS
    Returns the control flags of a security descriptor that was read with its DACL.

    .DESCRIPTION
    Checks the header of the descriptor (Get-MtAnssiAdDescriptorControl) and that the
    DACL-present flag (SE_DACL_PRESENT, 0x0004) is set, then returns the control field. A
    descriptor without a DACL is what a read without the right to read the DACL looks like: the
    other flags of such a descriptor prove nothing, so this throws instead of returning them.

    .PARAMETER Descriptor
    The bytes of the security descriptor.

    .EXAMPLE
    Get-MtAnssiAdDaclControl -Descriptor $bytes

    Returns, for example, 0x9004: self-relative, with a DACL, protected from inheritance.
    #>
    [CmdletBinding()]
    [OutputType([uint16])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Descriptor
    )

    $control = Get-MtAnssiAdDescriptorControl -Descriptor $Descriptor
    if (($control -band 0x0004) -eq 0) {
        throw 'The security descriptor holds no DACL: the identity may lack the right to read it.'
    }
    return $control
}
