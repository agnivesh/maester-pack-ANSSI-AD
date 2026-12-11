function Get-MtAnssiAdCertificateProblem {
    <#
    .SYNOPSIS
    Describes a DER-encoded certificate and lists its weaknesses, each with its ANSSI level.

    .DESCRIPTION
    Level 1: a DSA key, an RSA key under 1024 bits or with the ROCA fingerprint. Level 2: a
    certificate that cannot be parsed, with the error on one line of at most 200 characters.
    When a step fails after others found weaknesses, those are kept and the error is added.
    Level 3: an RSA key under 2048 bits, a public exponent under 65537, a signature hash other
    than SHA-2 or SHA-3. Elliptic curve keys are not judged beyond their signature. Returns
    Subject, NotAfter (UTC), Key, Problem (the problem texts), and Level (the most severe level,
    $null when there is no problem).

    .PARAMETER Certificate
    The DER-encoded certificate.

    .EXAMPLE
    Get-MtAnssiAdCertificateProblem -Certificate $bytes

    Returns one object describing the certificate.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Certificate
    )

    $subject = ''
    $notAfter = $null
    $keyName = ''
    $problem = [System.Collections.Generic.List[object]]::new()
    $x509 = $null
    try {
        $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate)
        $subject = $x509.Subject
        $notAfter = $x509.NotAfter.ToUniversalTime()
        $keyOid = $x509.PublicKey.Oid.Value
        $keyName = $x509.PublicKey.Oid.FriendlyName
        if ($keyOid -eq '1.2.840.10040.4.1') {
            $problem.Add([PSCustomObject]@{ Text = 'DSA key'; Level = 1 })
        }
        if ($keyOid -in @('1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10')) {
            $problem.AddRange([object[]]@(
                    Get-MtAnssiAdRsaKeyProblem -Key $x509.PublicKey.EncodedKeyValue.RawData))
        }
        $algorithm = $x509.SignatureAlgorithm
        if (Get-MtAnssiAdSignatureWeakness -Certificate $Certificate -Algorithm $algorithm.Value) {
            $hashName = $algorithm.FriendlyName
            if (-not $hashName) { $hashName = $algorithm.Value }
            $problem.Add([PSCustomObject]@{
                    Text = "Signature $hashName, not SHA-2 or SHA-3"; Level = 3 })
        }
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        Write-Verbose "The certificate cannot be parsed: $message"
        $text = "The certificate cannot be parsed: $message"
        $problem.Add([PSCustomObject]@{ Text = $text; Level = 2 })
    } finally {
        if ($null -ne $x509) { $x509.Dispose() }
    }

    $level = $null
    if ($problem.Count -gt 0) {
        $level = [int]($problem.Level | Measure-Object -Minimum).Minimum
    }
    [PSCustomObject]@{
        Subject  = $subject
        NotAfter = $notAfter
        Key      = $keyName
        Problem  = [string[]]@($problem | ForEach-Object -MemberName Text)
        Level    = $level
    }
}
