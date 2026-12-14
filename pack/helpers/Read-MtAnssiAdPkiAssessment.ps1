function Read-MtAnssiAdPkiAssessment {
    <#
    .SYNOPSIS
    Assesses the PKI containers for the check of their permissions, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdPkiContainerAssessment, with the Cert Publishers group of the forest root
    domain (RID 517) among the trusted principals: an enterprise CA of that domain gives it
    rights on its objects. In a child domain, a right of an administrator of the root is left out
    (Select-MtAnssiAdRowOutsideRoot). Returns Object, Finding, Gap, Reason and Note.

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
    $result.Gap = @(Format-MtAnssiAdCaHostGap -Read $read -SafeIdentity $reader.SafeIdentity) +
    @($listObject.Gap | Where-Object { $_ })
    $rows = @(Select-MtAnssiAdRowOutsideRoot -Context $Context -Row @($read.Finding))
    $result.Finding = @(foreach ($row in $rows) {
            $isHost = Test-MtAnssiAdPossibleCaHost -Row $row -CaHost $read.UnverifiedHost `
                -DomainSid $Context.DomainSid
            $row | Add-Member -PassThru -NotePropertyMembers @{
                Uncertain = $isHost
                Why       = 'It may be the account of a CA host that was not recognised.'
            }
        })
    return $result
}
