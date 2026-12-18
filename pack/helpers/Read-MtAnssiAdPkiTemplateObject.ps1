function Read-MtAnssiAdPkiTemplateObject {
    <#
    .SYNOPSIS
    Reads the certificate templates, the OID objects and the CAs of the forest.

    .DESCRIPTION
    One search under CN=Public Key Services in the Configuration partition returns every object
    with its owner and DACL, and the attributes that decide what a template allows: name flags,
    extended key usage, application policy, enrollment flags, authorized signatures, issuance
    policies (msPKI-Certificate-Policy), and for OID objects msPKI-Cert-Template-OID and
    msDS-OIDToGroupLink, and the attributes that tell a template or a CA that returned nothing
    (revision, flags, pKIDefaultKeySpec, msPKI-Template-Schema-Version, dNSHostName). The classes
    are picked after the search, since a filter on the class
    misses an object that hides it (Select-MtAnssiAdObjectOfClass). Reads the certificates of
    the CAs too, to tell which CA is trusted for logon (Get-MtAnssiAdTemplatePublication).
    Throws when the RootDSE does not name the Configuration partition or a search fails.

    .PARAMETER AdState
    The collected state, with RootDSE and ProtocolEvidence.

    .EXAMPLE
    Read-MtAnssiAdPkiTemplateObject -AdState $adState

    Returns Template, Oid, OidContainer and CaContainer (their distinguished names),
    IsCaContainerRead (the CA container came back with its class), Publication and
    CertificateFailure (the error when the certificates of the CAs could not be read), and
    EnrollmentService, which publish the templates.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $AdState
    )

    $evidence = $AdState.ProtocolEvidence
    $configuration = (Get-MtAnssiAdNamingContextHead -RootDse $AdState.RootDSE).Configuration
    $attribute = @('msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage',
        'msPKI-Certificate-Application-Policy', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature',
        'msPKI-Certificate-Policy', 'certificateTemplates', 'msPKI-Cert-Template-OID',
        'msDS-OIDToGroupLink', 'dNSHostName', 'revision', 'flags', 'pKIDefaultKeySpec',
        'msPKI-Template-Schema-Version')
    $pks = "CN=Public Key Services,CN=Services,$configuration"
    $all = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence -Scope Subtree -SearchBase $pks `
            -Attribute $attribute)
    $caDn = "CN=Enrollment Services,$pks"
    $caContainer = @($all | Where-Object { $_.DistinguishedName -ieq $caDn })[0]
    $service = @(Select-MtAnssiAdObjectOfClass -Object $all -Class 'pKIEnrollmentService' `
            -Below "CN=Enrollment Services,$pks")
    $certificates = Read-MtAnssiAdCaCertificate -Evidence $evidence `
        -ConfigurationNamingContext $configuration
    return [PSCustomObject]@{
        Template           = @(Select-MtAnssiAdObjectOfClass -Object $all `
                -Class 'pKICertificateTemplate' -Below "CN=Certificate Templates,$pks")
        Oid                = @(Select-MtAnssiAdObjectOfClass -Object $all `
                -Class 'msPKI-Enterprise-Oid' -Below "CN=OID,$pks")
        OidContainer       = "CN=OID,$pks"
        CaContainer        = $caDn
        IsCaContainerRead  = $null -ne $caContainer -and @($caContainer.ObjectClass).Count -gt 0
        EnrollmentService  = $service
        Publication        = Get-MtAnssiAdTemplatePublication -EnrollmentService $service `
            -CaCertificate $certificates.Object -ConfigurationNamingContext $configuration
        CertificateFailure = $certificates.Failure
    }
}
