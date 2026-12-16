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
    when ForestRootSid is given) on CN=AIA, CN=CDP and their descendants, never on shared
    containers such as NTAuthCertificates or Certification Authorities or on enrollment services.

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
    $finding = foreach ($row in $rights) {
        $dn = $row.DistinguishedName
        $isAiaOrCdp = $dn -eq "CN=AIA,$pks" -or $dn -like "*,CN=AIA,$pks" -or
            $dn -eq "CN=CDP,$pks" -or $dn -like "*,CN=CDP,$pks"
        $isPublisher = $certPublishers.Contains($row.Sid) -and $isAiaOrCdp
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
