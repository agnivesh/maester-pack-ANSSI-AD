function Test-MtAnssiAdPkiWeakCertificate {
    <#
    .SYNOPSIS
    ANSSI-AD-004: CA certificates in Active Directory should use strong keys and signatures.

    .DESCRIPTION
    Reads the cACertificate values of the certificationAuthority and pKIEnrollmentService
    objects below the Services container of the configuration partition (root CAs, AIA, the
    NTAuth store, enrollment services) and fails when a certificate has a weak key or signature.
    A DSA key, an RSA key under 1024 bits or with the ROCA weakness is level 1 (Critical); a
    certificate that cannot be parsed is level 2 (High); an RSA key under 2048 bits, an exponent
    under 65537 or a hash other than SHA-2 or SHA-3 is level 3 (Medium). Expired certificates
    are judged too; the most severe level is reported. The pack reads them itself, as the
    identity running Maester, and parses them with .NET.

    The test is skipped when the read fails, or when an object of either class is returned without
    its cACertificate value (not assessed) and no weak certificate is found. The same holds when an
    object below CN=Public Key Services hides its class, or List Object mode is on. A forest without
    certificates passes, and so does a store holding only the one-byte placeholder.

    Corresponds to the ANSSI Active Directory checkpoint vuln_certificates_vuln.

    .EXAMPLE
    Test-MtAnssiAdPkiWeakCertificate

    Returns $true when no certificate is weak, $false when one is, and $null when the test is
    skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdPkiWeakCertificate
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.004',
        Title = 'CA certificates in Active Directory should use strong keys and signatures',
        Product = 'ad',
        Feature = 'certificate-services',
        Area = 'infrastructure',
        ResourceType = 'CertificateAuthority',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'High',
        Mitre = 'T1649',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPkiWeakCertificate'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $services = "CN=Services,$($adState.RootDSE.ConfigurationNamingContext)"
    $read = Read-MtAnssiAdObject -State $adState -Subject 'objects that hold CA certificates' `
        -SearchBase $services -Class 'certificationAuthority', 'pKIEnrollmentService' `
        -Attribute 'objectClass' -BinaryAttribute 'cACertificate'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $held = @($read.Row | Where-Object { $_.Attribute.ContainsKey('cACertificate') })
    $bare = @($read.Row | Where-Object { -not $_.Attribute.ContainsKey('cACertificate') })
    $count = @($held | ForEach-Object { $_.Attribute['cACertificate'] } |
            Where-Object { Test-MtAnssiAdCertificateValue -Value $_ }).Count
    $findings = @(Get-MtAnssiAdCertificateFinding -Object $held)
    Write-Verbose "Certificates: $count, weak: $($findings.Count), not assessed: $($bare.Count)"

    $hidden = Format-MtAnssiAdHiddenCaObjectGap -Object $read.Hidden -ServicesDn $services
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = "$(Format-MtAnssiAdCertificateGap -Object $bare)$($hidden.Gap)$($listObject.Gap)".Trim()
    $note = "$gap $($hidden.Note)$($read.Note) $($listObject.Note)".Trim()
    if ($findings.Count -eq 0 -and $gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "None of the $count certificates read has a weak key or signature. $note")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade 1, 2, 3) -Result (
            "None of the $count certificates stored in Active Directory has a weak key or " +
            "signature. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -Column ([ordered]@{
            'Object'      = { $_.DistinguishedName }
            'Subject'     = { $_.Subject }
            'Valid until' = { Format-MtAnssiAdDate -Date $_.NotAfter -NullText 'Unknown' }
            'Problems'    = { $_.Problem -join '; ' }
            'Severity'    = { Get-MtAnssiAdSeverity -Grade $_.Level }
        })
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade @($findings.Level)) -Result (
        "$($findings.Count) of the $count certificates stored in Active Directory have a weak " +
        "key or signature. $note`n`n$table")
    return $false
}
