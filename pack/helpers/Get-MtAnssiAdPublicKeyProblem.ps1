function Get-MtAnssiAdPublicKeyProblem {
    <#
    .SYNOPSIS
    Lists the weaknesses of the public key of a certificate, each with its ANSSI level.

    .DESCRIPTION
    A DSA key is level 1. An RSA key is judged by Get-MtAnssiAdRsaKeyProblem. Any other key, such
    as an elliptic curve key, is not judged. Throws when an RSA key cannot be decoded.

    .PARAMETER PublicKey
    The PublicKey property of the X509Certificate2.

    .EXAMPLE
    Get-MtAnssiAdPublicKeyProblem -PublicKey $x509.PublicKey

    Returns objects with Text and Level.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.PublicKey] $PublicKey
    )

    $keyOid = $PublicKey.Oid.Value
    if ($keyOid -eq '1.2.840.10040.4.1') {
        [PSCustomObject]@{ Text = 'DSA key'; Level = 1 }
    }
    if ($keyOid -in '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10') {
        Get-MtAnssiAdRsaKeyProblem -Key $PublicKey.EncodedKeyValue.RawData
    }
}
