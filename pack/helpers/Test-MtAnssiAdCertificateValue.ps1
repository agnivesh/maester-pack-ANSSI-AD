function Test-MtAnssiAdCertificateValue {
    <#
    .SYNOPSIS
    Tells whether a cACertificate value can hold a certificate, or is the placeholder of an
    empty store.

    .DESCRIPTION
    cACertificate is a mandatory attribute of the certificationAuthority class (Microsoft Learn,
    Certification-Authority class), the class of the NTAuth store and of the AIA and root CA
    objects. When the last certificate of such a store is removed, for example with certutil
    -viewdelstore, the attribute cannot be cleared and keeps a placeholder value, a single zero
    byte. A value of one byte or none cannot be a DER certificate, so it is not one.

    .PARAMETER Value
    One cACertificate value, as bytes.

    .EXAMPLE
    Test-MtAnssiAdCertificateValue -Value ([byte[]](0))

    Returns $false: the placeholder of an empty store.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $Value
    )

    return $null -ne $Value -and $Value.Length -gt 1
}
