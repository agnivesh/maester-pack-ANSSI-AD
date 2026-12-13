function Read-MtAnssiAdSuppliedSubject {
    <#
    .SYNOPSIS
    Assesses the templates whose requester names a logon certificate, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdSuppliedSubjectAssessment. Returns Object (each template judged, and each
    that could not be, with its Problem), Finding, JudgedCount, Gap, Reason and Note. A template
    that was judged only in part is in Object once, with its Problem. In a child domain, a right
    of an administrator of the root is left out (Select-MtAnssiAdRowOutsideRoot). Gap is a sentence when List
    Object mode can hide a template (Get-MtAnssiAdListObjectGap).

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Read-MtAnssiAdSuppliedSubject -State $adState -Context $context

    Returns the enrollment rights to report in Finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Context
    )

    $reader = Get-MtAnssiAdReadContext -State $State
    $subject = 'The certificate templates and their permissions'
    $result = [pscustomobject]@{
        Object = @(); Finding = @(); JudgedCount = 0; Gap = ''; Reason = $null; Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $result.Gap = $listObject.Gap
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    try {
        $read = Get-MtAnssiAdSuppliedSubjectAssessment -AdState $State `
            -TrustedSid $Context.TrustedSid
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Judged | Where-Object { -not $_.Problem }) +
    @(foreach ($item in $read.Unread) {
            $name = if ($item.DistinguishedName) { $item.DistinguishedName } else { $item.Name }
            [pscustomobject]@{ DistinguishedName = $name; Problem = $item.Problem }
        })
    if ($read.CertificateFailure) {
        $failure = Format-MtAnssiAdReadFailure -Subject 'The certificates of the CAs' `
            -ErrorRecord $read.CertificateFailure -SafeIdentity $reader.SafeIdentity
        $result.Note += " $failure The result cannot say which templates a CA trusted for logon " +
        'publishes.'
    }
    $result.Finding = @(Select-MtAnssiAdRowOutsideRoot -Context $Context -Row @($read.Finding))
    $result.JudgedCount = @($read.Judged).Count
    return $result
}
