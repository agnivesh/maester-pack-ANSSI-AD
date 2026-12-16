function Get-MtAnssiAdCertificateProblem {
    <#
    .SYNOPSIS
    Describes a DER-encoded certificate and lists its weaknesses, each with its ANSSI level.

    .DESCRIPTION
    Level 1: a DSA key, an RSA key under 1024 bits or with the ROCA fingerprint. Level 2: a
    certificate that cannot be parsed, with the error on one line of at most 200 characters.
    The key and the signature are judged apart: when one cannot be read, the weaknesses of the
    other are kept and the error is added after them.
    Level 3: an RSA key under 2048 bits, a public exponent under 65537, a signature hash other
    than SHA-2 or SHA-3. Elliptic curve keys are not judged beyond their signature. Returns
    Subject, Issuer, NotAfter (UTC), Key, Problem (the problem texts), and Level (the most severe level,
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
    $issuer = ''
    $notAfter = $null
    $keyName = ''
    $problem = [System.Collections.Generic.List[object]]::new()
    $failure = [System.Collections.Generic.List[string]]::new()
    $x509 = $null
    try {
        $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate)
        $subject = $x509.Subject
        $issuer = $x509.Issuer
        $notAfter = $x509.NotAfter.ToUniversalTime()
        $keyName = $x509.PublicKey.Oid.FriendlyName
        try {
            $problem.AddRange([object[]]@(
                    Get-MtAnssiAdPublicKeyProblem -PublicKey $x509.PublicKey))
        } catch {
            $failure.Add($_.Exception.Message)
        }
        $algorithm = $x509.SignatureAlgorithm
        if (Get-MtAnssiAdSignatureWeakness -Certificate $Certificate -Algorithm $algorithm.Value) {
            $hashName = $algorithm.FriendlyName
            if (-not $hashName) { $hashName = $algorithm.Value }
            $problem.Add([PSCustomObject]@{
                    Text = "Signature $hashName, not SHA-2 or SHA-3"; Level = 3 })
        }
    } catch {
        $failure.Add($_.Exception.Message)
    } finally {
        if ($null -ne $x509) { $x509.Dispose() }
    }
    foreach ($message in $failure) {
        $text = 'The certificate cannot be parsed: ' +
        (ConvertTo-MtAnssiAdOneLine -Text $message -MaxLength 200)
        Write-Verbose $text
        $problem.Add([PSCustomObject]@{ Text = $text; Level = 2 })
    }

    $level = $null
    if ($problem.Count -gt 0) {
        $level = [int]($problem.Level | Measure-Object -Minimum).Minimum
    }
    [PSCustomObject]@{
        Subject  = $subject
        Issuer   = $issuer
        NotAfter = $notAfter
        Key      = $keyName
        Problem  = [string[]]@($problem | ForEach-Object -MemberName Text)
        Level    = $level
    }
}
