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
