function Test-MtAnssiAdPkiWeakCertificate {
    <#
    .SYNOPSIS
    ANSSI-AD-004: CA certificates in Active Directory should use strong keys and signatures.

    .DESCRIPTION
    Reads the certificates that Active Directory publishes to the forest (the cACertificate
    values below the Services container of the configuration partition: certification
    authorities, AIA objects, the NTAuth store and enrollment services) and fails when one has a
    weak key or signature. A DSA key, an RSA key under 1024 bits or with the ROCA weakness is
    level 1 (Critical); a certificate that cannot be parsed is level 2 (High); an RSA key under
    2048 bits, a public exponent under 65537 or a signature hash other than SHA-2 or SHA-3 is
    level 3 (Medium). Expired certificates are judged too. The most severe level found is
    reported.

    Maester does not collect these certificates, so the pack reads them itself, on the domain
    controller and with the TLS mode of Maester's connection, as the identity running Maester;
    the result names that identity. The certificates are parsed with .NET, which works on every
    platform.

    The test is skipped when the read fails. A forest without certificates passes, and so does a
    store whose only value is the one-byte placeholder left when its certificates were removed.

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

    $adState = Get-MtADDomainState -Categories @('Domain')
    $read = Read-MtAnssiAdObject -State $adState -Subject 'objects that hold CA certificates' `
        -SearchBase "CN=Services,$($adState.RootDSE.ConfigurationNamingContext)" `
        -Filter '(cACertificate=*)' -Attribute @() -BinaryAttribute 'cACertificate'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $count = 0
    foreach ($item in $read.Row) {
        $count += @($item.Attribute['cACertificate'] |
                Where-Object { Test-MtAnssiAdCertificateValue -Value $_ }).Count
    }
    $findings = @(Get-MtAnssiAdCertificateFinding -Object @($read.Row))
    Write-Verbose "Certificates: $count, weak: $($findings.Count)"

    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade 1, 2, 3) -Result (
            "None of the $count certificates stored in Active Directory has a weak key or " +
            "signature. $($read.Note)")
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
        "key or signature. $($read.Note)`n`n$table")
    return $false
}
