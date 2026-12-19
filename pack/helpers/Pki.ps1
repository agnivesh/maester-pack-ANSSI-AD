function Get-MtAnssiAdAuthenticationTemplate {
    <#
    .SYNOPSIS
    Selects the certificate templates that let the requester name a certificate used to log on.

    .DESCRIPTION
    Keeps a template when both of these hold, as ANSSI describes the finding. The requester can
    supply the name: msPKI-Certificate-Name-Flag has the subject bit (0x1) or the subject
    alternative name bit (0x10000). The certificate can be used to log on to Windows: the union
    of pKIExtendedKeyUsage and msPKI-Certificate-Application-Policy holds Client Authentication,
    PKINIT Client Authentication, Smart Card Logon, Any Purpose or Any Application Policy
    (Get-MtAnssiAdAnyPurposeOid), or is empty, which places no restriction on the use. The directory
    omits an attribute the identity cannot read (MS-ADTS 3.1.1.4.3), so a template that can be
    used to log on and whose name flags are missing or not a number is returned with Unread
    set: the caller counts it as not assessed. Each kept template also says whether it needs
    an approval before a certificate is issued: the enrollment flags ask the CA to hold all
    requests (0x2) or the template asks for authorized signatures (msPKI-RA-Signature above 0).
    A missing value of these two counts as no approval.

    .PARAMETER Template
    The certificate template objects, with msPKI-Certificate-Name-Flag, pKIExtendedKeyUsage,
    msPKI-Certificate-Application-Policy, msPKI-Enrollment-Flag and msPKI-RA-Signature in their
    Attribute table (each value an array of text, as Search-MtAnssiAdLdap returns them).

    .EXAMPLE
    Get-MtAnssiAdAuthenticationTemplate -Template $templates

    Returns the DistinguishedName, Name, ApprovalRequired and Unread of each template to judge.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    $logon = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2') +
    (Get-MtAnssiAdAnyPurposeOid)
    foreach ($item in $Template) {
        $attribute = $item.Attribute
        if ($null -eq $attribute) { $attribute = @{} }
        $usage = @($attribute['pKIExtendedKeyUsage'] | Where-Object { $_ }) +
            @($attribute['msPKI-Certificate-Application-Policy'] | Where-Object { $_ })
        $restricted = $usage.Count -gt 0
        if ($restricted -and @($usage | Where-Object { $logon -contains $_ }).Count -eq 0) {
            continue
        }
        # TryParse, because $null -as [int64] is 0: a missing value would read as no flag set.
        $nameFlag = [int64]0
        $text = [string]@($attribute['msPKI-Certificate-Name-Flag'])[0]
        $isRead = [int64]::TryParse($text, [ref]$nameFlag)
        if ($isRead -and ($nameFlag -band 0x10001) -eq 0) { continue }
        $holdsRequests = ((@($attribute['msPKI-Enrollment-Flag'])[0] -as [int64]) -band 2) -ne 0
        $signed = (@($attribute['msPKI-RA-Signature'])[0] -as [int64]) -gt 0
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            ApprovalRequired  = $holdsRequests -or $signed
            Unread            = -not $isRead
        }
    }
}

function Get-MtAnssiAdCaHostReason {
    <#
    .SYNOPSIS
    Says why the host of a CA is not accepted, or returns nothing when it is.

    .DESCRIPTION
    A host is accepted when its computer was found by name, the enrollment service shares a
    certificate with the AIA object of the CA, and the CA has an object in the CDP container
    under the name of the host. Without the certificates nothing can be compared, and the reason
    says only that.

    .PARAMETER Match
    The result of Resolve-MtAnssiAdCaHostSid.

    .PARAMETER Shared
    The enrollment service and the AIA object hold the same certificate.

    .PARAMETER CdpCount
    The number of objects in the CDP container under the name of the host.

    .PARAMETER CertificateUnread
    The certificates could not be read.

    .EXAMPLE
    Get-MtAnssiAdCaHostReason -Match $match -Shared $true -CdpCount 1

    Returns nothing for a host whose computer was found.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Match,
        [Parameter(Mandatory)] [bool] $Shared,
        [Parameter(Mandatory)] [int] $CdpCount,
        [switch] $CertificateUnread
    )

    if ($Match.Reason) { return $Match.Reason }
    if ($CertificateUnread) { return 'The certificates that tie it to the CA were not read.' }
    if (-not $Shared) {
        return 'The enrollment service shares no certificate with the AIA object of the CA.'
    }
    if ($CdpCount -eq 0) {
        return 'The CA has no object in the CDP container under the name of this host.'
    }
}

function Resolve-MtAnssiAdCaHostSid {
    <#
    .SYNOPSIS
    Finds the SID of the one collected computer that has a DNS host name.

    .DESCRIPTION
    Returns Sid, AccountName (the sAMAccountName without its final $, which is the NetBIOS name
    of the computer) and Reason. Sid is $null, with a sentence in Reason, when there is no host
    name, when no collected computer with a SID has it (a server of another domain is not
    collected), or when several have it, since the name then does not tell which one is meant.
    Names are compared without regard to case.

    .PARAMETER HostName
    The DNS host name, as an enrollment service gives it.

    .PARAMETER Computer
    The collected computers, with DnsHostName, SamAccountName and Sid.

    .EXAMPLE
    Resolve-MtAnssiAdCaHostSid -HostName 'ca1.contoso.com' -Computer $adState.Computers

    Returns the SID of that computer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()]
        [string] $HostName,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $result = [PSCustomObject]@{ Sid = $null; AccountName = ''; Reason = $null }
    if (-not $HostName) {
        $result.Reason = 'The enrollment service names no host.'
        return $result
    }
    $found = @($Computer | Where-Object {
            [string]$_.DnsHostName -eq $HostName -and (ConvertFrom-MtAnssiAdSidValue -Value $_.Sid)
        })
    if ($found.Count -eq 0) {
        $result.Reason = 'The host is not among the computers of the domain.'
    } elseif ($found.Count -gt 1) {
        $result.Reason = 'The name of the host is that of several computers.'
    } elseif ([string]$found[0].SamAccountName -notmatch '^([^$]+)\$$') {
        $result.Reason = 'The account name of the host was not read or is not that of a computer.'
    } else {
        $result.Sid = ConvertFrom-MtAnssiAdSidValue -Value $found[0].Sid
        $result.AccountName = $Matches[1]
    }
    return $result
}

function Test-MtAnssiAdSharedCertificate {
    <#
    .SYNOPSIS
    Tells whether a CA object holds a certificate that one of other CA objects holds too.

    .DESCRIPTION
    Certificates are compared byte for byte, distinguished names without regard to case. An
    object without certificates, or whose certificates were not read, shares none.

    .PARAMETER CaCertificate
    The certificates of the CA objects, from Search-MtAnssiAdCaCertificate.

    .PARAMETER First
    The distinguished name of one object.

    .PARAMETER Second
    The distinguished names of the others.

    .EXAMPLE
    Test-MtAnssiAdSharedCertificate -CaCertificate $certificates -First $service -Second $aia

    Returns $true when the enrollment service and an AIA object hold the same certificate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CaCertificate,

        [Parameter(Mandatory)]
        [string] $First,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Second
    )

    $held = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($item in $CaCertificate) {
        if ($item.DistinguishedName -ne $First) { continue }
        foreach ($value in $item.Certificate) {
            $null = $held.Add([Convert]::ToBase64String($value))
        }
    }
    foreach ($item in $CaCertificate) {
        if ($item.DistinguishedName -notin $Second) { continue }
        foreach ($value in $item.Certificate) {
            if ($held.Contains([Convert]::ToBase64String($value))) { return $true }
        }
    }
    return $false
}

function Get-MtAnssiAdCaHost {
    <#
    .SYNOPSIS
    Finds the computer that hosts each enterprise CA, and the PKI objects of that CA alone.

    .DESCRIPTION
    Microsoft documents that the computer of a CA holds full control of the AIA object of the CA
    and of its CRL distribution points (Microsoft Learn, Migrate a Certification Authority). It
    documents no right on the objects all CAs share (the NTAuthCertificates store, the AIA and
    CDP containers), so those are never among the objects of a CA.

    The enrollment service names the host in dNSHostName, which anyone who can write the service
    can change. The host is therefore accepted only when the service can be tied to the CA: it
    shares a certificate with the AIA object of the same name, the CA has a CRL distribution
    point below the container named after the host, and one collected computer has that DNS name.
    The container has the NetBIOS name of the host, at most 15 characters, so it is compared
    with the account name of the computer, not with its DNS name.

    Returns one object per enrollment service: CaName, HostName, Sid and Reason, and OwnDn, the
    names of the enrollment service and of the objects named after the CA in the AIA,
    Certification Authorities and KRA containers and in the CDP container of the host. Sid is
    $null, with the reason in Reason, when the host is not accepted: a caller names it. The
    names come from the directory: escape them in a result.

    .PARAMETER Object
    The PKI objects, with dNSHostName in the Attribute table of the enrollment services.

    .PARAMETER CaCertificate
    The certificates of the CA objects, from Search-MtAnssiAdCaCertificate.

    .PARAMETER Computer
    The collected computers, with DnsHostName, SamAccountName and Sid. A CA server of another
    domain is not among them.

    .PARAMETER CertificateUnread
    The certificates could not be read: no host is accepted, and CandidateSid holds the SID of the
    computer with the host name of the service, whose rights cannot be judged.

    .EXAMPLE
    Get-MtAnssiAdCaHost -Object $objects -CaCertificate $certificates -Computer $computers

    Returns the host of each CA, with its SID or the reason it is not accepted.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CaCertificate,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [switch] $CertificateUnread
    )

    $service = @($Object | Where-Object { $_.ObjectClass -contains 'pKIEnrollmentService' })
    foreach ($item in $service) {
        $hostName = [string]@($item.Attribute['dNSHostName'])[0]
        # 'CN=<CA>', as the directory escapes it; a renewed CA adds a number in parentheses.
        $rdn = [regex]::Split($item.DistinguishedName, '(?<=(?:^|[^\\])(?:\\\\)*),')[0]
        $name = "^$([regex]::Escape($rdn))(\(\d+\))?,"
        $pks = ',CN=Public Key Services,'
        $match = Resolve-MtAnssiAdCaHostSid -HostName $hostName -Computer $Computer
        # The name of a host that was not found is not known: any object of the CA may be its own.
        $short = if ($match.AccountName) { [regex]::Escape($match.AccountName) } else { '[^,]+' }
        $aia = @($Object.DistinguishedName -match "${name}CN=AIA$pks")
        $cdp = @($Object.DistinguishedName -match "${name}CN=$short,CN=CDP$pks")
        $other = @($Object.DistinguishedName -match
            "${name}CN=(Certification Authorities|KRA)$pks")

        $shares = Test-MtAnssiAdSharedCertificate -CaCertificate $CaCertificate `
            -First $item.DistinguishedName -Second $aia
        $reason = Get-MtAnssiAdCaHostReason -Match $match -Shared $shares -CdpCount $cdp.Count `
            -CertificateUnread:$CertificateUnread
        [PSCustomObject]@{
            CaName       = $item.Name
            HostName     = $hostName
            Sid          = if ($reason) { $null } else { $match.Sid }
            CandidateSid = if ($CertificateUnread) { $match.Sid } else { $null }
            Reason       = $reason
            OwnDn        = [string[]]@(@($item.DistinguishedName) + $aia + $cdp + $other)
        }
    }
}

function Get-MtAnssiAdRocaFingerprint {
    <#
    .SYNOPSIS
    Tells whether an RSA modulus carries the fingerprint of keys weak to ROCA (CVE-2017-15361).

    .DESCRIPTION
    Keys generated by the vulnerable Infineon library have primes of the form k * M + (65537^a
    mod M), so for every small prime p their modulus modulo p lies in the group generated by
    65537 modulo p. This is the fingerprint test published with the ROCA research (Nemec et
    al., 2017, crocs-muni/roca, 38 primes from 3 to 167): the modulus matches when every
    remainder lies in its group. A random modulus almost never does. The groups are computed
    rather than copied as bit masks; they are the same.

    .PARAMETER Modulus
    The modulus, most significant byte first.

    .EXAMPLE
    Get-MtAnssiAdRocaFingerprint -Modulus $key.Modulus

    Returns $true when the modulus matches the fingerprint.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Modulus
    )

    $primes = @(3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79,
        83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167)
    foreach ($prime in $primes) {
        $remainder = 0
        foreach ($value in $Modulus) { $remainder = ($remainder * 256 + $value) % $prime }
        $generator = 65537 % $prime
        $power = 1
        do {
            if ($power -eq $remainder) { break }
            $power = ($power * $generator) % $prime
        } while ($power -ne 1)
        if ($power -ne $remainder) { return $false }
    }
    return $true
}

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

function Get-MtAnssiAdRsaKeyProblem {
    <#
    .SYNOPSIS
    Lists the weaknesses of an RSA public key, each with its ANSSI level.

    .DESCRIPTION
    Level 1: a modulus shorter than 1024 bits, or a modulus with the ROCA fingerprint (tested
    from 1024 bits; a shorter key is already level 1). Level 3: a modulus shorter than 2048 bits,
    or a public exponent below 65537. Returns nothing for a sound key. Throws when the key cannot
    be decoded.

    .PARAMETER Key
    The DER-encoded RSAPublicKey of the certificate.

    .EXAMPLE
    Get-MtAnssiAdRsaKeyProblem -Key $certificate.PublicKey.EncodedKeyValue.RawData

    Returns objects with Text and Level.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Key
    )

    $rsa = Get-MtAnssiAdRsaPublicKey -Key $Key
    if ($rsa.BitLength -lt 1024) {
        [PSCustomObject]@{ Text = "RSA key of $($rsa.BitLength) bits, under 1024"; Level = 1 }
    } else {
        if (Get-MtAnssiAdRocaFingerprint -Modulus $rsa.Modulus) {
            [PSCustomObject]@{ Text = 'RSA key with the ROCA weakness'; Level = 1 }
        }
        if ($rsa.BitLength -lt 2048) {
            [PSCustomObject]@{ Text = "RSA key of $($rsa.BitLength) bits, under 2048"; Level = 3 }
        }
    }
    if ($rsa.Exponent -lt 65537) {
        [PSCustomObject]@{ Text = "RSA public exponent $($rsa.Exponent), under 65537"; Level = 3 }
    }
}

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

function Get-MtAnssiAdSignatureWeakness {
    <#
    .SYNOPSIS
    Tells whether a certificate is signed with a hash other than SHA-2 or SHA-3.

    .DESCRIPTION
    Compares the signature algorithm of the certificate with the RSA, ECDSA, DSA and EdDSA
    signature algorithms based on SHA-2 or SHA-3 (OIDs from RFC 4055, RFC 5758, RFC 8692, NIST
    CSOR and RFC 8410). For RSASSA-PSS the hash is read from the algorithm parameters of the
    certificate with the .NET DER reader; with no hash given, PSS uses SHA-1 (RFC 4055).
    Anything else, MD5 and SHA-1 included, is weak. Throws when the parameters of a PSS
    signature cannot be read.

    .PARAMETER Certificate
    The DER-encoded certificate.

    .PARAMETER Algorithm
    The OID of the signature algorithm, as X509Certificate2.SignatureAlgorithm.Value gives it.

    .EXAMPLE
    Get-MtAnssiAdSignatureWeakness -Certificate $bytes -Algorithm '1.2.840.113549.1.1.5'

    Returns $true: SHA-1 with RSA.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Certificate,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Algorithm
    )

    $strong = @(
        '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
        '1.2.840.113549.1.1.14', '1.2.840.113549.1.1.15', '1.2.840.113549.1.1.16',
        '1.2.840.10045.4.3.1', '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4',
        '1.3.101.112', '1.3.101.113')
    foreach ($last in 1..16) { $strong += "2.16.840.1.101.3.4.3.$last" }
    if ($Algorithm -in $strong) { return $false }
    if ($Algorithm -ne '1.2.840.113549.1.1.10') { return $true }

    $contextSpecific = [System.Formats.Asn1.TagClass]::ContextSpecific
    $hashTag = [System.Formats.Asn1.Asn1Tag]::new($contextSpecific, 0)
    try {
        $rules = [System.Formats.Asn1.AsnEncodingRules]::DER
        $outer = [System.Formats.Asn1.AsnReader]::new($Certificate, $rules).ReadSequence()
        $null = $outer.ReadEncodedValue()
        $signature = $outer.ReadSequence()
        $null = $signature.ReadObjectIdentifier()
        if (-not $signature.HasData) { return $true }
        $parameter = $signature.ReadSequence()
        if (-not $parameter.HasData -or -not $parameter.PeekTag().HasSameClassAndValue($hashTag)) {
            return $true
        }
        $hash = $parameter.ReadSequence($hashTag).ReadSequence().ReadObjectIdentifier()
    } catch {
        throw ('The DER data of the RSASSA-PSS signature algorithm cannot be read: ' +
            $_.Exception.Message)
    }
    return $hash -notmatch '^2\.16\.840\.1\.101\.3\.4\.2\.([1-9]|10)$'
}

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

function Get-MtAnssiAdCertificateFinding {
    <#
    .SYNOPSIS
    Lists the weak certificates held by directory objects, most severe first.

    .DESCRIPTION
    Judges every cACertificate value of every object with Get-MtAnssiAdCertificateProblem and
    returns one row per certificate that has a problem: the object's distinguished name, the
    certificate's subject, expiry date (expired certificates are judged too) and problems, and
    the most severe level. Rows are sorted by level, then distinguished name, then subject.

    cACertificate is mandatory on certificationAuthority objects (the NTAuth store, the AIA and
    root CA objects), so a store whose last certificate is removed keeps a placeholder value, a
    single zero byte. A value of one byte or none cannot be a certificate: it is not judged
    (Test-MtAnssiAdCertificateValue).

    .PARAMETER Object
    The objects as Search-MtAnssiAdLdap returns them: DistinguishedName and an Attribute table
    whose cACertificate values are bytes.

    .EXAMPLE
    Get-MtAnssiAdCertificateFinding -Object $objects

    Returns the weak certificates.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $rows = foreach ($item in $Object) {
        foreach ($certificate in $item.Attribute['cACertificate']) {
            if (-not (Test-MtAnssiAdCertificateValue -Value $certificate)) { continue }
            $assessment = Get-MtAnssiAdCertificateProblem -Certificate $certificate
            if ($null -eq $assessment.Level) { continue }
            [PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Subject           = $assessment.Subject
                Issuer            = $assessment.Issuer
                NotAfter          = $assessment.NotAfter
                Problem           = $assessment.Problem
                Level             = $assessment.Level
            }
        }
    }
    return @($rows | Sort-Object -Property Level, DistinguishedName, Subject)
}

function Test-MtAnssiAdTemplatePlace {
    <#
    .SYNOPSIS
    Tells whether an object is where a CA looks for its certificate templates.

    .DESCRIPTION
    The certificateTemplates attribute of an enrollment service gives names only. A CA loads the
    templates directly below CN=Certificate Templates of the PKI container, so an object with a
    published name elsewhere, or in a container below it, is not the published template.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Test-MtAnssiAdTemplatePlace -DistinguishedName $template.DistinguishedName

    Returns $true for a template that a CA can load.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $parent = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,'
    return $DistinguishedName -match "^CN=(?:[^,\\]|\\.)+,$parent"
}

function Get-MtAnssiAdEnrollmentFinding {
    <#
    .SYNOPSIS
    Turns enrollment rights on templates into ANSSI findings with a level.

    .DESCRIPTION
    Keeps the enrollment rights on templates that let the requester name a certificate used to log
    on (matched by distinguished name). ANSSI gives this finding level 1 only, so every right has
    level 1. Each row also says whether any CA publishes the template and whether a CA trusted for
    logon does, in which case the attack works today. Template names are compared without regard
    to case. Only a template where a CA looks for it counts as published
    (Test-MtAnssiAdTemplatePlace).

    .PARAMETER Right
    The rows of Get-MtAnssiAdEnrollmentRight.

    .PARAMETER Template
    The templates to judge, from Get-MtAnssiAdAuthenticationTemplate.

    .PARAMETER Publication
    The result of Get-MtAnssiAdTemplatePublication.

    .EXAMPLE
    Get-MtAnssiAdEnrollmentFinding -Right $rights -Template $templates -Publication $publication

    Returns the rows to report, with Level 1, Published, Trusted and ApprovalRequired set.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Right,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template,

        [Parameter(Mandatory)]
        [object] $Publication
    )

    $judged = @{}
    foreach ($item in $Template) { $judged[$item.DistinguishedName] = $item }

    foreach ($row in $Right) {
        $template = $judged[$row.DistinguishedName]
        if ($null -eq $template) { continue }
        $isInPlace = Test-MtAnssiAdTemplatePlace -DistinguishedName $row.DistinguishedName
        $trusted = $isInPlace -and $Publication.Trusted.Contains([string]$row.Name)
        $publishedBy = ''
        $labels = $null
        if ($isInPlace -and $Publication.Published.Contains([string]$row.Name) -and
            $Publication.PublishedBy -and
            $Publication.PublishedBy.TryGetValue([string]$row.Name, [ref]$labels)) {
            $publishedBy = @($labels) -join '; '
        }
        [PSCustomObject]@{
            DistinguishedName = $row.DistinguishedName
            Name              = $row.Name
            Sid               = $row.Sid
            Control           = $row.Control
            Level             = 1
            IsInherited       = $row.IsInherited
            Published         = $isInPlace -and
            $Publication.Published.Contains([string]$row.Name)
            PublishedBy       = $publishedBy
            Trusted           = $trusted
            ApprovalRequired  = $template.ApprovalRequired
        }
    }
}

function Get-MtAnssiAdEnrollmentRight {
    <#
    .SYNOPSIS
    Lists the principals outside the trusted set that can enroll in certificate templates.

    .DESCRIPTION
    Runs Get-MtAnssiAdAceControl with its own rules: the Certificate-Enrollment extended right,
    all extended rights, or full control. Autoenrollment, reading, and the rights to change the
    template (which ANSSI-AD-002 reports) do not count, and the Owner rows are left out, since
    owning is a right to change the template. Returns one row per entry with DistinguishedName,
    Name, Sid, Control, Level (1) and IsInherited. Throws for a template whose DACL was not
    read, because its rights are unknown.

    .PARAMETER Object
    The template objects, as returned by Search-MtAnssiAdObjectSecurity.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid).

    .EXAMPLE
    Get-MtAnssiAdEnrollmentRight -Object $templates -TrustedSid $trusted

    Returns the enrollment rights held by untrusted principals.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    $table = @(
        , @('GenericAll', 0x10000000, '*')
        , @('GenericAll', 0xF01FF, '*')
        , @('Enroll', 0x100, '0e10c968-78fb-11d2-90d4-00c04f79dc55')
        , @('AllExtendedRights', 0x100, '')
    )
    $rule = foreach ($row in $table) {
        [PSCustomObject]@{
            Control = $row[0]; Level = 1; Mask = [uint32]$row[1]; ObjectType = $row[2]
            Class = $null; IgnoreType = $null
        }
    }
    return @(Get-MtAnssiAdAceControl -Object $Object -TrustedSid $TrustedSid -Rule $rule |
            Where-Object { $_.Control -ne 'Owner' })
}

function Get-MtAnssiAdMissingTemplate {
    <#
    .SYNOPSIS
    Names the published certificate templates that were not among the templates read.

    .DESCRIPTION
    The certificateTemplates attribute of an enrollment service names the templates its CA issues
    from. A name that matches no template directly below CN=Certificate Templates belongs to a
    template that was deleted, or that is hidden from the identity that read: its enrollment
    rights are not known. Returns one object per such name, once, in the form of the rows of
    Get-MtAnssiAdAuthenticationTemplate with Unread set and the reason in Problem. Names are
    compared without regard to case.

    .PARAMETER EnrollmentService
    The enrollment services, with certificateTemplates in their Attribute table.

    .PARAMETER Template
    The templates read, with Name and DistinguishedName.

    .EXAMPLE
    Get-MtAnssiAdMissingTemplate -EnrollmentService $services -Template $templates

    Returns the templates to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    $inPlace = @($Template | Where-Object {
            Test-MtAnssiAdTemplatePlace -DistinguishedName ([string]$_.DistinguishedName) })
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($inPlace | ForEach-Object { [string]$_.Name }),
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($service in $EnrollmentService) {
        foreach ($name in $service.Attribute['certificateTemplates']) {
            if (-not $name -or -not $seen.Add([string]$name)) { continue }
            [PSCustomObject]@{
                DistinguishedName = ''
                Name              = [string]$name
                ApprovalRequired  = $false
                Unread            = $true
                Problem           = 'A CA publishes it, but it was not found.'
            }
        }
    }
}

function Get-MtAnssiAdPkiContainerRule {
    <#
    .SYNOPSIS
    Returns the rights that let a principal take over a certificate container or CA object.

    .DESCRIPTION
    ANSSI says that dangerous permissions on the certificate containers allow an attacker to add a
    malicious certification authority. The rows, in matching order and in the form of the rows of
    Get-MtAnssiAdAceRule, are full control, the right to change permissions or owner, writing all
    attributes, writing the cACertificate attribute (the list of CAs that a container or the
    NTAuthCertificates store trusts), writing certificateTemplates on an enrollment service, and
    creating child objects (adding a CA). ANSSI gives this finding level 1 only, so every row is
    level 1. Reading, enrolling and the other rights are not listed.

    .EXAMPLE
    Get-MtAnssiAdPkiContainerRule

    Returns the rows to give to Get-MtAnssiAdAceControl.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $caCertificate = 'bf967932-0de6-11d0-a285-00aa003049e2'
    $certTemplates = '2a39c5b1-8960-11d1-aebc-0000f80367c1'
    $table = @(
        , @('GenericAll', 0x10000000, '*', $null)
        , @('GenericAll', 0xF01FF, '*', $null)
        , @('WriteDacl', 0x40000, '*', $null)
        , @('WriteOwner', 0x80000, '*', $null)
        , @('GenericWrite', 0x40000000, '*', $null)
        , @('GenericWrite', 0x20, '', $null)
        , @('WriteCaCertificate', 0x20, $caCertificate, $null)
        , @('WriteCertificateTemplates', 0x20, $certTemplates, @('pKIEnrollmentService'))
        , @('CreateChild', 0x1, '*', $null)
    )
    foreach ($row in $table) {
        $class = $null
        if ($null -ne $row[3]) {
            $class = [System.Collections.Generic.HashSet[string]]::new([string[]]$row[3],
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        [PSCustomObject]@{
            Control = $row[0]; Level = 1; Mask = [uint32]$row[1]; ObjectType = $row[2]
            Class = $class; IgnoreType = $null
        }
    }
}

function Search-MtAnssiAdCaCertificate {
    <#
    .SYNOPSIS
    Reads the certificates of the CA objects of the forest with the pack's own search.

    .DESCRIPTION
    Finds the certificationAuthority objects (the NTAuthCertificates store, the AIA and root CA
    objects) and the enrollment services below CN=Public Key Services by class, never by their
    cACertificate attribute, which the directory omits when the identity cannot read it. Returns
    one object each with DistinguishedName, Name, Certificate (the values that can be a
    certificate: Test-MtAnssiAdCertificateValue) and Unread, set when no cACertificate value was
    returned. An object that hides its objectClass is not returned (MS-ADTS 3.1.1.4.3): a CA is
    then trusted less, never more, so no finding is lost. Throws when the search fails.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER ConfigurationNamingContext
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Search-MtAnssiAdCaCertificate -Evidence $evidence -ConfigurationNamingContext $configuration

    Returns the CA objects with their certificates as bytes.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $ConfigurationNamingContext
    )

    $rows = Search-MtAnssiAdLdap -Evidence $Evidence `
        -SearchBase "CN=Public Key Services,CN=Services,$ConfigurationNamingContext" `
        -Filter '(|(objectClass=certificationAuthority)(objectClass=pKIEnrollmentService))' `
        -Attribute 'name' -BinaryAttribute 'cACertificate'
    $objects = foreach ($row in $rows) {
        $value = $row.Attribute['cACertificate']
        [PSCustomObject]@{
            DistinguishedName = $row.DistinguishedName
            Name              = [string]@($row.Attribute['name'])[0]
            Certificate       = [object[]]@($value |
                    Where-Object { Test-MtAnssiAdCertificateValue -Value $_ })
            Unread            = $null -eq $value
        }
    }
    return @($objects)
}

function Read-MtAnssiAdCaCertificate {
    <#
    .SYNOPSIS
    Reads the certificates of the CA objects, or returns the error of the search.

    .DESCRIPTION
    Wraps Search-MtAnssiAdCaCertificate for the checks that judge permissions first and need the
    certificates only to tell which CAs these belong to. A failure must not throw away what was
    already read, so it is returned in Failure, for the caller to report. Returns Object and
    Failure.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER ConfigurationNamingContext
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Read-MtAnssiAdCaCertificate -Evidence $evidence -ConfigurationNamingContext $configuration

    Returns the CA objects in Object, or the error record in Failure.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $ConfigurationNamingContext
    )

    $result = [pscustomobject]@{ Object = @(); Failure = $null }
    try {
        $result.Object = @(Search-MtAnssiAdCaCertificate -Evidence $Evidence `
                -ConfigurationNamingContext $ConfigurationNamingContext)
    } catch {
        $result.Failure = $_
    }
    return $result
}

function Get-MtAnssiAdPublishedPkiDn {
    <#
    .SYNOPSIS
    Returns the PKI objects on which the Cert Publishers group has rights by default.

    .DESCRIPTION
    These are CN=AIA and CN=CDP with every object below them, and the CA objects (class
    certificationAuthority) below CN=Certification Authorities. That container itself, and any
    other object in it, is not among them.

    .PARAMETER Object
    The objects read below CN=Public Key Services, with DistinguishedName and ObjectClass.

    .PARAMETER PublicKeyServicesDn
    The distinguished name of CN=Public Key Services.

    .EXAMPLE
    Get-MtAnssiAdPublishedPkiDn -Object $objects -PublicKeyServicesDn $pks

    Returns their distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $PublicKeyServicesDn
    )

    foreach ($item in $Object) {
        $dn = [string]$item.DistinguishedName
        foreach ($name in 'AIA', 'CDP') {
            $container = "CN=$name,$PublicKeyServicesDn"
            if ($dn -eq $container -or
                (Test-MtAnssiAdDnBelow -DistinguishedName $dn -ContainerDn $container)) { $dn }
        }
        if ($item.ObjectClass -contains 'certificationAuthority' -and
            (Test-MtAnssiAdDnBelow -DistinguishedName $dn `
                -ContainerDn "CN=Certification Authorities,$PublicKeyServicesDn")) { $dn }
    }
}

function Get-MtAnssiAdPkiContainerAssessment {
    <#
    .SYNOPSIS
    Lists who outside the trusted set controls the PKI containers and CA objects of the forest.

    .DESCRIPTION
    Reads the owner and permissions of the objects below CN=Public Key Services in the
    Configuration partition: the containers, the certification authority objects (including the
    NTAuthCertificates store), the enrollment services, the CRL distribution points and the key
    recovery agents. The certificate templates are left to ANSSI-AD-002. The search returns every
    object and the classes are picked after it, so that an object that hides its class is seen
    (Select-MtAnssiAdObjectOfClass) and returned in Unread. Rights come from
    Get-MtAnssiAdPkiContainerRule. Besides the trusted set, a default CA installation is expected
    to give rights to the computer that hosts the CA on the objects of that CA alone
    (Get-MtAnssiAdCaHost), and to the Cert Publishers group of the domain (and of the forest root
    when ForestRootSid is given) on the objects of Get-MtAnssiAdPublishedPkiDn, never on shared
    objects such as NTAuthCertificates or on enrollment services.

    Returns the objects read (Object), the findings on the objects that could be judged (Finding),
    the objects whose owner or permissions could not be read (Unread), for the caller to count as
    not assessed, and the CA hosts that were not accepted, each with its Reason (UnverifiedHost):
    their rights are among the findings, and the caller names them, for example the host of a CA
    in another domain, whose SID is not known. Throws when the SID of the domain or the naming
    contexts were not read, or a search fails. CertificateFailure is the error when the
    certificates of the CAs could not be read: no host is then accepted, and the caller must not
    take a right of the CandidateSid of a host on the objects of its CA for a certain finding.

    .PARAMETER AdState
    The collected state, with Domain, RootDSE, Computers and ProtocolEvidence.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid). Not changed.

    .PARAMETER ForestRootSid
    Optional SID of the forest root domain, to also accept its Cert Publishers group on CA objects.

    .EXAMPLE
    Get-MtAnssiAdPkiContainerAssessment -AdState $adState -TrustedSid $trusted

    Returns the objects counted and the rights held by untrusted principals.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $AdState,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid,

        [AllowEmptyString()]
        [string] $ForestRootSid = ''
    )

    $domainSid = Get-MtAnssiAdDomainSid -Domain $AdState.Domain
    if (-not $domainSid) {
        throw 'The SID of the domain was not read: the Cert Publishers group is found by it.'
    }
    $configuration = (Get-MtAnssiAdNamingContextHead -RootDse $AdState.RootDSE).Configuration
    $classes = 'container', 'certificationAuthority', 'pKIEnrollmentService',
    'cRLDistributionPoint', 'msPKI-PrivateKeyRecoveryAgent'
    $pks = "CN=Public Key Services,CN=Services,$configuration"
    $all = @(Search-MtAnssiAdObjectSecurity -Evidence $AdState.ProtocolEvidence `
            -SearchBase $pks -Scope Subtree -Attribute 'dNSHostName')
    $objects = @(Select-MtAnssiAdObjectOfClass -Object $all -Class $classes |
            Where-Object {
                $_.ObjectClass.Count -gt 0 -or
                -not (Test-MtAnssiAdDnBelow -DistinguishedName $_.DistinguishedName `
                        -ContainerDn "CN=Certificate Templates,$pks")
            })

    $certPublishers = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@("$domainSid-517"), [System.StringComparer]::OrdinalIgnoreCase)
    if ($ForestRootSid) { $null = $certPublishers.Add("$ForestRootSid-517") }
    $certificates = Read-MtAnssiAdCaCertificate -Evidence $AdState.ProtocolEvidence `
        -ConfigurationNamingContext $configuration
    $caHost = @(Get-MtAnssiAdCaHost -Object $objects -CaCertificate $certificates.Object `
            -Computer $AdState.Computers -CertificateUnread:($null -ne $certificates.Failure))

    $readable = @($objects | Where-Object { $null -ne $_.Ace })
    $rights = @(Get-MtAnssiAdAceControl -Object $readable -TrustedSid $TrustedSid `
            -Rule @(Get-MtAnssiAdPkiContainerRule))
    $published = @(Get-MtAnssiAdPublishedPkiDn -Object $objects -PublicKeyServicesDn $pks)
    $finding = foreach ($row in $rights) {
        $dn = $row.DistinguishedName
        $isPublisher = $certPublishers.Contains($row.Sid) -and $published -contains $dn
        $own = $caHost.Where({ $_.OwnDn -contains $dn -and $_.Sid -eq $row.Sid })
        if (-not $isPublisher -and $own.Count -eq 0) { $row }
    }
    return [PSCustomObject]@{
        Object             = $objects
        Finding            = @($finding)
        Unread             = @($objects | Where-Object { $_.Problem })
        UnverifiedHost     = @($caHost | Where-Object { $_.Reason })
        CertificateFailure = $certificates.Failure
    }
}

function Get-MtAnssiAdSmartCardRootReason {
    <#
    .SYNOPSIS
    Returns the reason to skip ANSSI-AD-074 after the read of the domain root, or nothing.

    .DESCRIPTION
    ANSSI-AD-074 reads msDS-Behavior-Version and msDS-ExpirePasswordsOnSmartCardOnlyAccounts
    from the domain root. The test cannot judge the domain when the read returned no entry (a
    domain always has a root: the identity may lack read access), when the functional level was
    not read or is not a number, or when the level is below Windows Server 2016 (7), where the
    attribute takes no effect.

    .PARAMETER Row
    The entries returned by Search-MtAnssiAdLdap for the domain root.

    .PARAMETER Context
    The context returned by Get-MtAnssiAdReadContext.

    .EXAMPLE
    Get-MtAnssiAdSmartCardRootReason -Row $rows -Context $context

    Returns $null when the domain can be judged, otherwise the sentence to skip with.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Context
    )

    if ($Row.Count -eq 0) {
        return "The domain root was not assessed: the pack, reading as $($Context.SafeIdentity), " +
        'received no entry. A domain always has one: the identity may lack read access.'
    }

    $level = 0
    $text = [string]@($Row[0].Attribute['msDS-Behavior-Version'])[0]
    if (-not [int]::TryParse($text, [ref]$level)) {
        return 'The functional level of the domain was not read (msDS-Behavior-Version), so ' +
        'the test cannot tell whether the attribute takes effect.'
    }
    if ($level -lt 7) {
        return "The domain functional level is $level, below Windows Server 2016 (level 7), " +
        'the level from which msDS-ExpirePasswordsOnSmartCardOnlyAccounts takes effect. See ' +
        'ANSSI-AD-017.'
    }
    return $null
}

function Get-MtAnssiAdTemplateFinding {
    <#
    .SYNOPSIS
    Turns the dangerous rights found on certificate templates into ANSSI findings.

    .DESCRIPTION
    Keeps the rights that let a principal change a template and gives each its level: 1 when the
    template is published (named in the certificateTemplates attribute of an enrollment service,
    so a CA issues certificates from it) and the right is level 1 in the control table, 2
    otherwise. AllExtendedRights is left out: on a template it grants enrollment, not control.
    Template names are compared without regard to case. Only a template where a CA looks for it
    counts as published (Test-MtAnssiAdTemplatePlace). PublishedBy names the enrollment
    services that publish the template.

    .PARAMETER Row
    The rows of Get-MtAnssiAdAceControl for the template objects.

    .PARAMETER EnrollmentService
    The enrollment service objects, with certificateTemplates in their Attribute dictionary.

    .EXAMPLE
    Get-MtAnssiAdTemplateFinding -Row $rows -EnrollmentService $services

    Returns the rows to report, with Level and Published set.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService
    )

    $published = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $byName = [System.Collections.Generic.Dictionary[string, string[]]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($service in $EnrollmentService) {
        $label = ([string]$service.DistinguishedName -split '(?<!\\),', 2)[0] -replace '^CN=', ''
        foreach ($name in $service.Attribute['certificateTemplates']) {
            $null = $published.Add([string]$name)
            $key = [string]$name
            [string[]]$existing = if ($byName.ContainsKey($key)) { @($byName[$key]) } else { @() }
            $byName[$key] = @($existing + @($label) | Select-Object -Unique)
        }
    }

    foreach ($item in $Row) {
        if ($item.Control -eq 'AllExtendedRights') { continue }
        $isPublished = $published.Contains([string]$item.Name) -and
        (Test-MtAnssiAdTemplatePlace -DistinguishedName $item.DistinguishedName)
        $level = 2
        if ($isPublished -and $item.Level -eq 1) { $level = 1 }
        $publishedBy = ''
        $labels = $null
        if ($isPublished -and $byName.TryGetValue([string]$item.Name, [ref]$labels)) {
            $publishedBy = @($labels) -join '; '
        }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            Sid               = $item.Sid
            Control           = $item.Control
            Level             = $level
            IsInherited       = $item.IsInherited
            Published         = $isPublished
            PublishedBy       = $publishedBy
        }
    }
}

function Get-MtAnssiAdTrustedCaName {
    <#
    .SYNOPSIS
    Finds the CAs whose certificate is in the NTAuthCertificates store.

    .DESCRIPTION
    Windows accepts certificates for logon only from CAs whose certificate is one of the
    certificates of the NTAuthCertificates store (the cACertificate attribute of that object).
    Enterprise CAs add themselves to it. The store is found by its full distinguished name, since
    a CA object elsewhere can have the same name. Returns the distinguished names of the objects,
    other than the store itself, that hold one of those certificates, for example the enrollment
    services. Certificates are compared byte for byte, distinguished names without regard to case.
    When the NTAuthCertificates store is not among the certificates, or its certificates were not
    read, no CA is found to be trusted for logon and the result is empty. No verdict may rest on
    that: it only tells which templates can be abused today.

    .PARAMETER CaCertificate
    The objects with certificates read from the directory (Search-MtAnssiAdCaCertificate): the
    NTAuthCertificates store, the enrollment services and others.

    .PARAMETER ConfigurationNamingContext
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Get-MtAnssiAdTrustedCaName -CaCertificate $certificates `
        -ConfigurationNamingContext $configuration

    Returns the set of distinguished names of the CA objects trusted for logon.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]], [object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CaCertificate,

        [Parameter(Mandatory)]
        [string] $ConfigurationNamingContext
    )

    $storeDn = 'CN=NTAuthCertificates,CN=Public Key Services,CN=Services,' +
    $ConfigurationNamingContext
    $inStore = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($store in @($CaCertificate | Where-Object {
                $_.DistinguishedName -eq $storeDn })) {
        foreach ($certificate in $store.Certificate) {
            $null = $inStore.Add([Convert]::ToBase64String($certificate))
        }
    }

    $trusted = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $CaCertificate) {
        if ($item.DistinguishedName -eq $storeDn) { continue }
        foreach ($certificate in $item.Certificate) {
            if ($inStore.Contains([Convert]::ToBase64String($certificate))) {
                $null = $trusted.Add([string]$item.DistinguishedName)
            }
        }
    }
    return , $trusted
}

function Get-MtAnssiAdTemplatePublication {
    <#
    .SYNOPSIS
    Finds the certificate templates that CAs publish, and those that a CA trusted for logon does.

    .DESCRIPTION
    A template is published when the certificateTemplates attribute of an enrollment service names
    it, so that CA issues certificates from it. It is also trusted when that CA is trusted for
    logon, which Get-MtAnssiAdTrustedCaName decides from the NTAuthCertificates store; the CA is
    found by the distinguished name of its enrollment service. Template names are compared without
    regard to case. Without an NTAuthCertificates store no CA is trusted for logon.

    .PARAMETER EnrollmentService
    The enrollment service objects, with certificateTemplates in their Attribute dictionary.

    .PARAMETER CaCertificate
    The objects with certificates read from the directory (Search-MtAnssiAdCaCertificate): the
    NTAuthCertificates store and the enrollment services.

    .PARAMETER ConfigurationNamingContext
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Get-MtAnssiAdTemplatePublication -EnrollmentService $services -CaCertificate $certificates `
        -ConfigurationNamingContext $configuration

    Returns the Published and Trusted sets of template names, and PublishedBy, a map from
    template name to the labels of the enrollment services that publish it.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CaCertificate,

        [Parameter(Mandatory)]
        [string] $ConfigurationNamingContext
    )

    $trustedCa = Get-MtAnssiAdTrustedCaName -CaCertificate $CaCertificate `
        -ConfigurationNamingContext $ConfigurationNamingContext
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $published = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $trusted = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $byName = [System.Collections.Generic.Dictionary[string, string[]]]::new($ignoreCase)
    foreach ($service in $EnrollmentService) {
        $isTrusted = $trustedCa.Contains([string]$service.DistinguishedName)
        $label = ([string]$service.DistinguishedName -split '(?<!\\),', 2)[0] -replace '^CN=', ''
        foreach ($name in $service.Attribute['certificateTemplates']) {
            $null = $published.Add([string]$name)
            if ($isTrusted) { $null = $trusted.Add([string]$name) }
            $key = [string]$name
            [string[]]$existing = if ($byName.ContainsKey($key)) { @($byName[$key]) } else { @() }
            $byName[$key] = @($existing + @($label) | Select-Object -Unique)
        }
    }
    return [PSCustomObject]@{ Published = $published; Trusted = $trusted; PublishedBy = $byName }
}

function Get-MtAnssiAdTemplateRight {
    <#
    .SYNOPSIS
    Lists the dangerous rights that AdminSDHolder passes on to the objects it protects.

    .DESCRIPTION
    Active Directory copies the permissions of AdminSDHolder to protected users, computers and
    groups (MS-ADTS 3.1.1.6.1). A right on an attribute of one of these classes therefore
    matters, although AdminSDHolder is a container. Judges the object once as each class
    (Get-MtAnssiAdUntrustedRight) and returns each right once.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Object
    The AdminSDHolder object, as Read-MtAnssiAdPermission returns it.

    .EXAMPLE
    Get-MtAnssiAdTemplateRight -Context $context -Object $read.Object

    Returns the rows to give to Write-MtAnssiAdPermissionVerdict.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($class in @(, @('top', 'user')) + @(, @('top', 'user', 'computer')) +
        @(, @('top', 'group'))) {
        $copy = foreach ($item in $Object) {
            $clone = $item.PSObject.Copy()
            $clone.ObjectClass = $class
            $clone
        }
        foreach ($row in @(Get-MtAnssiAdUntrustedRight -Context $Context -Object @($copy))) {
            if ($seen.Add("$($row.Sid)|$($row.Control)|$($row.IsInherited)")) { $row }
        }
    }
}

function Read-MtAnssiAdCaObject {
    <#
    .SYNOPSIS
    Reads the objects that hold CA certificates with the pack's own search, or says why not.

    .DESCRIPTION
    Searches CN=Services of the configuration partition for the certificationAuthority and
    pKIEnrollmentService objects. That search misses an object that hides its class, so a second
    one reads every object below CN=Public Key Services, where Windows keeps the CA certificates.
    It does not read all of CN=Services, which can hold the whole configuration of Exchange.

    Returns Row, the objects of these classes and those that hide their class but show a
    cACertificate value; HiddenCount, the other objects below CN=Public Key Services that hide
    their class, without those below CN=Certificate Templates, where administrators often remove
    the read right of ordinary accounts; Note, how the objects were read, after the limit of the
    search; and Reason, the sentence to skip the test with, $null when the rows can be judged.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $read = Read-MtAnssiAdCaObject -State $adState

    Returns the objects in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Row = @(); HiddenCount = 0; Note = ''; Reason = $null }
    $services = "CN=Services,$($State.RootDSE.ConfigurationNamingContext)"
    $pks = "CN=Public Key Services,$services"
    $search = @{
        State           = $State
        Subject         = 'objects that hold CA certificates'
        Class           = 'certificationAuthority', 'pKIEnrollmentService'
        Attribute       = 'objectClass'
        BinaryAttribute = 'cACertificate'
    }
    $byClass = Read-MtAnssiAdObject @search -SearchBase $services `
        -Filter '(|(objectClass=certificationAuthority)(objectClass=pKIEnrollmentService))'
    $result.Reason = $byClass.Reason
    if ($result.Reason) { return $result }
    $below = Read-MtAnssiAdObject @search -SearchBase $pks
    $result.Reason = $below.Reason
    if ($result.Reason) { return $result }

    $shown = @($below.Hidden | Where-Object { $_.Attribute.ContainsKey('cACertificate') })
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $result.Row = @(@($below.Row) + $shown + @($byClass.Row) |
            Where-Object { $seen.Add($_.DistinguishedName) })
    $result.HiddenCount = @($below.Hidden | Where-Object {
            -not $_.Attribute.ContainsKey('cACertificate') -and
            -not (Test-MtAnssiAdDnBelow -DistinguishedName $_.DistinguishedName `
                    -ContainerDn "CN=Certificate Templates,$pks")
        }).Count
    $result.Note = 'An object that hides its class goes unnoticed outside CN=Public Key ' +
    'Services, and below its CN=Certificate Templates when it hides its certificates too. ' +
    (Format-MtAnssiAdReadNote `
            -Subject "The objects that hold CA certificates ($($result.Row.Count))" `
            -Context (Get-MtAnssiAdReadContext -State $State))
    return $result
}

function Test-MtAnssiAdPossibleCaHost {
    <#
    .SYNOPSIS
    Tells whether a right may be the one that the host of a CA has on the objects of its CA.

    .DESCRIPTION
    A host that was not accepted (Get-MtAnssiAdCaHost) still has its rights, and they must not be
    reported as certain findings. Only the objects of that CA count: no host is expected to
    have rights on the objects that all CAs share. The trustee is the computer with the name of
    the host when it is known (CandidateSid). When the host was not found among the computers
    of the domain, it may be any account of another domain.

    .PARAMETER Row
    The right, a row of Get-MtAnssiAdAceControl.

    .PARAMETER CaHost
    The hosts that were not accepted.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Test-MtAnssiAdPossibleCaHost -Row $row -CaHost $read.UnverifiedHost -DomainSid $sid

    Returns $true for a right of the host of a CA in another domain on the AIA object of the CA.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $CaHost,
        [Parameter(Mandatory)] [string] $DomainSid
    )

    $isOther = $Row.Sid -like 'S-1-5-21-*' -and $Row.Sid -notlike "$DomainSid-*"
    foreach ($item in $CaHost) {
        if ($item.OwnDn -notcontains $Row.DistinguishedName) { continue }
        $isMatch = if ($item.CandidateSid) { $Row.Sid -eq $item.CandidateSid } else { $isOther }
        if ($isMatch) { return $true }
    }
    return $false
}

function Read-MtAnssiAdPkiAssessment {
    <#
    .SYNOPSIS
    Assesses the PKI containers for the check of their permissions, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdPkiContainerAssessment, passing the forest root domain SID so that its
    Cert Publishers group (RID 517) is accepted on CA objects alongside the scanned domain's. In a
    child domain, a right of an administrator of the root is left out
    (Select-MtAnssiAdRowOutsideRoot). Returns Object, Finding, Gap, Reason and Note.

    Gap names, escaped for markdown, the hosts of CAs that were not accepted on the objects of
    their CA, each with the reason. The SID of a host in another domain is not known, so while
    there is such a host, a right held by an account of another domain is marked Uncertain: it
    may be that host or the Cert Publishers group of its domain. A right of an account of the
    scanned domain is a finding.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and Configuration categories.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Read-MtAnssiAdPkiAssessment -State $adState -Context $context

    Returns the rights to report in Finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Context
    )

    $reader = Get-MtAnssiAdReadContext -State $State
    $subject = 'The permissions of the certificate containers and CA objects'
    $result = [pscustomobject]@{
        Object = @(); Finding = @(); Gap = @(); Reason = $null; Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    try {
        $read = Get-MtAnssiAdPkiContainerAssessment -AdState $State `
            -TrustedSid $Context.TrustedSid -ForestRootSid $Context.ForestRootSid
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Object)
    $result.Gap = @(Format-MtAnssiAdCaHostGap -Read $read -SafeIdentity $reader.SafeIdentity) +
    @($listObject.Gap | Where-Object { $_ })
    $rows = @(Select-MtAnssiAdRowOutsideRoot -Context $Context -Row @($read.Finding))
    $result.Finding = @(foreach ($row in $rows) {
            $isHost = Test-MtAnssiAdPossibleCaHost -Row $row -CaHost $read.UnverifiedHost `
                -DomainSid $Context.DomainSid
            $row | Add-Member -PassThru -NotePropertyMembers @{
                Uncertain = $isHost
                Why       = 'It may be the account of a CA host that was not recognised.'
            }
        })
    return $result
}

function Read-MtAnssiAdTemplatePermission {
    <#
    .SYNOPSIS
    Reads the certificate templates with their permissions and the CAs that publish them.

    .DESCRIPTION
    Reads every object below CN=Public Key Services in the Configuration partition
    (Read-MtAnssiAdPermission) and returns Object (the templates, those that hide their class
    included), EnrollmentService, Gap, Reason and Note. Gap names the templates that a CA
    publishes and that were not found, escaped for markdown: they were deleted or are hidden.
    When the container itself was not found, Object holds it with its Problem.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER ConfigurationDn
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Read-MtAnssiAdTemplatePermission -State $adState -ConfigurationDn $configuration

    Returns the templates in Object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $ConfigurationDn
    )

    $pks = "CN=Public Key Services,CN=Services,$ConfigurationDn"
    $read = Read-MtAnssiAdPermission -State $State -SearchBase $pks `
        -Subject 'The permissions of the certificate templates' -Attribute 'certificateTemplates'
    $result = [pscustomobject]@{
        Object = @(); EnrollmentService = @(); Reason = $read.Reason; Note = $read.Note
        Gap    = @($read.Gap | Where-Object { $_ })
    }
    $result.Object = @($read.Object | Where-Object { $_.DistinguishedName -eq $pks -and
            $_.Problem -and $null -eq $_.Attribute })
    if ($result.Reason -or $result.Object.Count -gt 0) { return $result }

    $result.Object = @(Select-MtAnssiAdObjectOfClass -Object $read.Object `
            -Class 'pKICertificateTemplate' -Below "CN=Certificate Templates,$pks")
    $result.EnrollmentService = @(Select-MtAnssiAdObjectOfClass -Object $read.Object `
            -Class 'pKIEnrollmentService' -Below "CN=Enrollment Services,$pks")
    $missing = @(Get-MtAnssiAdMissingTemplate -Template $result.Object `
            -EnrollmentService $result.EnrollmentService)
    if ($missing.Count -gt 0) {
        $shown = foreach ($item in ($missing | Select-Object -First 5)) {
            Get-MtSafeMarkdown $item.Name
        }
        $result.Gap += "$($missing.Count) templates that a CA publishes were not found: " +
        "$($shown -join ', ')."
    }
    return $result
}
