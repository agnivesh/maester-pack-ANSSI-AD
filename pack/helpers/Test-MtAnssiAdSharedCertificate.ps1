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
