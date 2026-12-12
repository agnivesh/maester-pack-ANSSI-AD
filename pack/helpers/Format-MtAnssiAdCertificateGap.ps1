function Format-MtAnssiAdCertificateGap {
    <#
    .SYNOPSIS
    Says how many objects that can hold CA certificates were returned without one, or nothing.

    .DESCRIPTION
    Returns a text for the result, empty when every object had its cACertificate value.

    .PARAMETER UnreadCount
    The number of objects on which cACertificate is mandatory (certificationAuthority): the
    identity cannot read the value, so they were not assessed.

    .PARAMETER ServiceCount
    The number of enrollment services (pKIEnrollmentService), on which it is optional: an unset
    value cannot be told from one the identity cannot read.

    .EXAMPLE
    Format-MtAnssiAdCertificateGap -UnreadCount 0 -ServiceCount 0

    Returns ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $UnreadCount,

        [Parameter(Mandatory)]
        [int] $ServiceCount
    )

    $gap = ''
    if ($UnreadCount -gt 0) {
        $gap += 'Objects that hold CA certificates returned without their cACertificate value ' +
        "were not assessed: $UnreadCount (the identity may lack read access to it). "
    }
    if ($ServiceCount -gt 0) {
        $gap += 'Enrollment services returned without a cACertificate value, which is optional ' +
        "on them: $ServiceCount. "
    }
    return $gap
}
