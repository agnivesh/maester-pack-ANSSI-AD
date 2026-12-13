function Read-MtAnssiAdSuppliedSubject {
    <#
    .SYNOPSIS
    Assesses the templates whose requester names a logon certificate, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdSuppliedSubjectAssessment. Returns Object (each template judged, and each
    that could not be, with its Problem), Finding, JudgedCount, Reason and Note. A template that
    was judged only in part is in Object once, with its Problem.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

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
        Object = @(); Finding = @(); JudgedCount = 0; Reason = $null
        Note   = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    }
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
    $result.Finding = @($read.Finding)
    $result.JudgedCount = @($read.Judged).Count
    return $result
}
