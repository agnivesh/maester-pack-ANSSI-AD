function Get-MtAnssiAdSuppliedSubjectAssessment {
    <#
    .SYNOPSIS
    Reads the PKI objects of the forest and works out the findings of ANSSI-AD-003.

    .DESCRIPTION
    Reads, from CN=Public Key Services in the Configuration partition, the certificate templates
    (with their permissions and the attributes that tell whether the requester names the
    certificate, what it can be used for and whether it needs an approval), the enrollment
    services that publish them, and the certificates of the CAs and of the NTAuthCertificates
    store. Selects the templates that let the requester name a certificate used to log on
    (Get-MtAnssiAdAuthenticationTemplate) and lists who outside the trusted set can enroll.

    Returns the templates that were judged (Judged; one can be in Unread too when only a part of
    its permissions could be judged), the findings (Finding) and the templates that could not be
    judged (Unread), for the caller to count as not assessed: those whose name flags were not
    returned, those whose owner, permissions or class could not be read, and the published names
    that match no template read (Get-MtAnssiAdMissingTemplate). One search returns every object
    and the classes are picked after it, since a filter on the class misses an object that hides
    it (Select-MtAnssiAdObjectOfClass). Throws when the RootDSE does not name the Configuration
    partition or a search fails. CertificateFailure is the error when the certificates of the CAs
    could not be read: no CA is then known to be trusted for logon, which only affects the remark
    about it.

    .PARAMETER AdState
    The collected state, with RootDSE and ProtocolEvidence.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid).

    .EXAMPLE
    Get-MtAnssiAdSuppliedSubjectAssessment -AdState $adState -TrustedSid $trusted

    Returns the templates judged and the enrollment rights of untrusted principals on them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $AdState,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    $evidence = $AdState.ProtocolEvidence
    $configuration = (Get-MtAnssiAdNamingContextHead -RootDse $AdState.RootDSE).Configuration
    $attribute = @('msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage',
        'msPKI-Certificate-Application-Policy', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature',
        'certificateTemplates')
    $pks = "CN=Public Key Services,CN=Services,$configuration"
    $all = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence -Scope Subtree -SearchBase $pks `
            -Attribute $attribute)
    $templates = @(Select-MtAnssiAdObjectOfClass -Object $all -Class 'pKICertificateTemplate' `
            -Below "CN=Certificate Templates,$pks")
    $enrollment = @(Select-MtAnssiAdObjectOfClass -Object $all -Class 'pKIEnrollmentService' `
            -Below "CN=Enrollment Services,$pks")
    $certificates = Read-MtAnssiAdCaCertificate -Evidence $evidence `
        -ConfigurationNamingContext $configuration
    $publication = Get-MtAnssiAdTemplatePublication -EnrollmentService $enrollment `
        -CaCertificate $certificates.Object -ConfigurationNamingContext $configuration

    $selected = @(Get-MtAnssiAdAuthenticationTemplate -Template $templates)
    $byDn = @{}
    foreach ($item in $templates) { $byDn[$item.DistinguishedName] = $item }
    foreach ($item in $selected) {
        $problem = $byDn[$item.DistinguishedName].Problem
        if (-not $problem -and $item.Unread) { $problem = 'The name flags were not returned.' }
        $item | Add-Member -NotePropertyName Problem -NotePropertyValue $problem
    }
    $unread = @($selected | Where-Object { $_.Problem })
    $judged = @($selected | Where-Object {
            -not $_.Unread -and $null -ne $byDn[$_.DistinguishedName].Ace
        })
    $objects = @($judged | ForEach-Object { $byDn[$_.DistinguishedName] })
    $rights = @(Get-MtAnssiAdEnrollmentRight -Object $objects -TrustedSid $TrustedSid)
    return [PSCustomObject]@{
        Judged  = $judged
        Finding = @(Get-MtAnssiAdEnrollmentFinding -Right $rights -Template $judged `
                -Publication $publication)
        Unread  = $unread + @(Get-MtAnssiAdMissingTemplate -EnrollmentService $enrollment `
                -Template $templates)
        CertificateFailure = $certificates.Failure
    }
}
