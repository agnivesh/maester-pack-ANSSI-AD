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
