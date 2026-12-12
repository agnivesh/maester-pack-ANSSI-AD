function Format-MtAnssiAdCertificateGap {
    <#
    .SYNOPSIS
    Says how many objects that hold CA certificates were returned without their cACertificate
    value.

    .DESCRIPTION
    Returns a text for the result, empty when no object is given. Enrollment services
    (pKIEnrollmentService) are counted apart: one can also be left over from a certification
    authority that no longer exists, and is then removed. An object whose class was not returned
    is counted with the others.

    .PARAMETER Object
    The objects returned without cACertificate, as Search-MtAnssiAdLdap returns them, with
    objectClass.

    .EXAMPLE
    Format-MtAnssiAdCertificateGap -Object @()

    Returns ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $service = @($Object | Where-Object {
            $_.Attribute['objectClass'] -contains 'pKIEnrollmentService'
        }).Count
    $other = $Object.Count - $service
    $gap = ''
    if ($other -gt 0) {
        $gap += 'Objects that hold CA certificates returned without their cACertificate value ' +
        "were not assessed: $other (the identity may lack read access to it). "
    }
    if ($service -gt 0) {
        $gap += 'Enrollment services returned without their cACertificate value were not ' +
        "assessed: $service (the identity may lack read access to it, or the object may be left " +
        'over from a certification authority that no longer exists). '
    }
    return $gap
}
