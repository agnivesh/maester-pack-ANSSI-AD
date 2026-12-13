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
