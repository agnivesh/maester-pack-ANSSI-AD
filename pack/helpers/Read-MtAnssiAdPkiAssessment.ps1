function Read-MtAnssiAdPkiAssessment {
    <#
    .SYNOPSIS
    Assesses the PKI containers for the check of their permissions, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdPkiContainerAssessment, with the Cert Publishers group of the forest root
    domain (RID 517) among the trusted principals: an enterprise CA of that domain gives it
    rights on its objects. Returns Object, Finding, Gap, Reason and Note.

    Gap names, escaped for markdown, the hosts of CAs that were not accepted on the objects of
    their CA, each with the reason. The SID of a host in another domain is not known, so while
    there is such a host, a right held by an account of another domain is marked Uncertain: it
    may be that host or the Cert Publishers group of its domain. A right of an account of the
    scanned domain is a finding.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and Configuration categories.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Read-MtAnssiAdPkiAssessment -State $adState -Context $context

    Returns the rights to report in Finding.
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
    $subject = 'The permissions of the certificate containers and CA objects'
    $result = [pscustomobject]@{
        Object = @(); Finding = @(); Gap = @(); Reason = $null; Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    $trusted = [System.Collections.Generic.HashSet[string]]::new($Context.TrustedSid,
        [System.StringComparer]::OrdinalIgnoreCase)
    if ($Context.ForestRootSid) { $null = $trusted.Add("$($Context.ForestRootSid)-517") }
    try {
        $read = Get-MtAnssiAdPkiContainerAssessment -AdState $State -TrustedSid $trusted
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Object)
    $result.Gap = @(foreach ($item in $read.UnverifiedHost) {
            "The host $(Get-MtSafeMarkdown $item.HostName) of the CA " +
            "$(Get-MtSafeMarkdown $item.CaName) was not accepted on the objects of its CA. " +
            $item.Reason
        }) + @($listObject.Gap | Where-Object { $_ })
    $own = '^' + [regex]::Escape($Context.DomainSid) + '-'
    $result.Finding = @(foreach ($row in $read.Finding) {
            $isOther = $row.Sid -like 'S-1-5-21-*' -and $row.Sid -notmatch $own
            $isUncertain = $read.UnverifiedHost.Count -gt 0 -and $isOther
            $row | Add-Member -PassThru -NotePropertyMembers @{
                Uncertain = $isUncertain
                Why       = 'It may be the account of a CA host whose SID is not known.'
            }
        })
    return $result
}
