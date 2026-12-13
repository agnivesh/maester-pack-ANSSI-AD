function Get-MtAnssiAdSecurityDescriptorOwnerSid {
    <#
    .SYNOPSIS
    Returns the owner SID of a self-relative security descriptor read over LDAP.

    .DESCRIPTION
    The header of a self-relative security descriptor (MS-DTYP 2.4.6) holds the offset of the
    owner SID at byte 4. Reads the SID there with Get-MtAnssiAdSidAt, byte by byte, so this works
    on every platform. Returns $null when there is no descriptor or the owner offset is 0 (no
    owner, as when the descriptor was read without the owner flag). Throws when the header is
    not valid (Get-MtAnssiAdDescriptorControl), or the owner offset points inside the 20-byte
    header, outside the bytes or at something that is not a SID.

    .PARAMETER Descriptor
    The nTSecurityDescriptor value, as bytes.

    .EXAMPLE
    Get-MtAnssiAdSecurityDescriptorOwnerSid -Descriptor $row.Attribute['nTSecurityDescriptor'][0]

    Returns the owner SID as text, for example S-1-5-21-1-2-3-512.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $Descriptor
    )

    if ($null -eq $Descriptor) { return $null }
    $null = Get-MtAnssiAdDescriptorControl -Descriptor $Descriptor
    $offset = [BitConverter]::ToUInt32($Descriptor, 4)
    if ($offset -eq 0) { return $null }
    if ($offset -lt 20) {
        throw "The owner at position $offset lies inside the header of the security descriptor."
    }
    return Get-MtAnssiAdSidAt -Bytes $Descriptor -Offset $offset
}
