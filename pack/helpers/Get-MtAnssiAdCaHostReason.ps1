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
