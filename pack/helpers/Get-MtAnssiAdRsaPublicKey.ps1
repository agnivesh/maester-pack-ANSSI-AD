function Get-MtAnssiAdRsaPublicKey {
    <#
    .SYNOPSIS
    Reads the modulus and the public exponent of a DER-encoded RSA public key.

    .DESCRIPTION
    Decodes an RSAPublicKey structure (RFC 8017: a SEQUENCE of the modulus and the public
    exponent, both INTEGER), which is the content of the public key of an RSA certificate, with
    the .NET DER reader (System.Formats.Asn1.AsnReader). Returns the modulus bytes, most
    significant first and without a sign byte, its length in bits and the exponent. An exponent
    too large for 64 bits is returned as [uint64]::MaxValue.

    Throws when the data is not such a structure in DER, holds anything after it, or has a
    modulus or an exponent that is not positive.

    .PARAMETER Key
    The DER-encoded RSAPublicKey.

    .EXAMPLE
    Get-MtAnssiAdRsaPublicKey -Key $certificate.PublicKey.EncodedKeyValue.RawData

    Returns Modulus, BitLength and Exponent.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Key
    )

    $rules = [System.Formats.Asn1.AsnEncodingRules]::DER
    $reader = [System.Formats.Asn1.AsnReader]::new([byte[]]$Key, $rules)
    $sequence = $reader.ReadSequence()
    $modulus = $sequence.ReadInteger()
    $exponent = $sequence.ReadInteger()
    $sequence.ThrowIfNotEmpty()
    $reader.ThrowIfNotEmpty()
    if ($modulus.Sign -le 0 -or $exponent.Sign -le 0) {
        throw 'The RSA public key has a modulus or an exponent that is not positive.'
    }

    $value = [uint64]::MaxValue
    if ($exponent -le [System.Numerics.BigInteger]::new([uint64]::MaxValue)) {
        $value = [uint64]$exponent
    }
    [PSCustomObject]@{
        Modulus   = $modulus.ToByteArray($true, $true)
        BitLength = [int]$modulus.GetBitLength()
        Exponent  = $value
    }
}
