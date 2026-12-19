function Read-MtAnssiAdAddedTemplate {
    <#
    .SYNOPSIS
    Assesses the templates of one weakness, such as ESC2, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdAddedTemplateAssessment. Returns Object (each template judged, and each
    that could not be, with its Problem), Finding, Judged, Gap, Reason, Note, and the counts, the
    publication of the assessment. In a child domain, a right of an administrator of the root is
    left out (Select-MtAnssiAdRowOutsideRoot). Note ends with the note on the policies that have
    no OID object (Get-MtAnssiAdUnlinkedPolicyNote). Gap is a sentence when List Object mode can
    hide a template or an OID object (Get-MtAnssiAdListObjectGap). Note says how and as whom the
    objects were read, and that the certificates of the CAs were not read, when they were not.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Kind
    AnyPurpose (ESC2), EnrollmentAgent (ESC3), OidGroup (ESC13) or VersionOne (ESC15).

    .EXAMPLE
    Read-MtAnssiAdAddedTemplate -State $adState -Context $context -Kind AnyPurpose

    Returns the enrollment rights to report in Finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [ValidateSet('AnyPurpose', 'EnrollmentAgent', 'OidGroup', 'VersionOne')]
        [string] $Kind
    )

    $reader = Get-MtAnssiAdReadContext -State $State
    $subject = 'The certificate templates, the issuance policies and their permissions'
    $result = [pscustomobject]@{
        Object = @(); Finding = @(); Judged = @(); Gap = ''; Reason = $null; Note = ''
        HeldCount = 0; UnpublishedCount = 0; Publication = $null; CaCount = 0
        UnreadUnpublished = 0
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $result.Gap = $listObject.Gap
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    try {
        $read = Get-MtAnssiAdAddedTemplateAssessment -AdState $State `
            -TrustedSid $Context.TrustedSid -Kind $Kind
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Judged) + @(foreach ($item in $read.Unread) {
            $name = if ($item.DistinguishedName) { $item.DistinguishedName } else { $item.Name }
            [pscustomobject]@{ DistinguishedName = $name; Problem = $item.Problem }
        })
    if ($read.CertificateFailure) {
        $failure = Format-MtAnssiAdReadFailure -Subject 'The certificates of the CAs' `
            -ErrorRecord $read.CertificateFailure -SafeIdentity $reader.SafeIdentity
        $result.Note += " $failure The result cannot say which CA is trusted for logon."
    }
    $result.Finding = @(Select-MtAnssiAdRowOutsideRoot -Context $Context -Row @($read.Finding))
    $result.Judged = @($read.Judged)
    $result.HeldCount = $read.HeldCount
    $result.UnpublishedCount = $read.UnpublishedCount
    $result.Publication = $read.Publication
    $result.CaCount = $read.CaCount
    $result.Note += $read.CaNote
    $result.UnreadUnpublished = $read.UnreadUnpublished
    $result.Note += $read.PolicyNote
    return $result
}
