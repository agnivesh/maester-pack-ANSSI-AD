function Get-MtAnssiAdCertificateFinding {
    <#
    .SYNOPSIS
    Lists the weak certificates held by directory objects, most severe first.

    .DESCRIPTION
    Judges every cACertificate value of every object with Get-MtAnssiAdCertificateProblem and
    returns one row per certificate that has a problem: the object's distinguished name, the
    certificate's subject, expiry date (expired certificates are judged too) and problems, and
    the most severe level. Rows are sorted by level, then distinguished name, then subject.

    cACertificate is mandatory on certificationAuthority objects (the NTAuth store, the AIA and
    root CA objects), so a store whose last certificate is removed keeps a placeholder value, a
    single zero byte. A value of one byte or none cannot be a certificate: it is not judged
    (Test-MtAnssiAdCertificateValue).

    .PARAMETER Object
    The objects as Search-MtAnssiAdLdap returns them: DistinguishedName and an Attribute table
    whose cACertificate values are bytes.

    .EXAMPLE
    Get-MtAnssiAdCertificateFinding -Object $objects

    Returns the weak certificates.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $rows = foreach ($item in $Object) {
        foreach ($certificate in $item.Attribute['cACertificate']) {
            if (-not (Test-MtAnssiAdCertificateValue -Value $certificate)) { continue }
            $assessment = Get-MtAnssiAdCertificateProblem -Certificate $certificate
            if ($null -eq $assessment.Level) { continue }
            [PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Subject           = $assessment.Subject
                Issuer            = $assessment.Issuer
                NotAfter          = $assessment.NotAfter
                Problem           = $assessment.Problem
                Level             = $assessment.Level
            }
        }
    }
    return @($rows | Sort-Object -Property Level, DistinguishedName, Subject)
}
