function Read-MtAnssiAdDfsrPermission {
    <#
    .SYNOPSIS
    Reads the DFSR objects of SYSVOL for the check of their permissions, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdDfsrSysvolObject. Returns Object, Gap, Reason and Note. Gap has a sentence
    when the replication group of SYSVOL was not found, and one that names the domain
    controllers below which no DFSR setting was found: SYSVOL is then not replicated with DFSR,
    or the objects are hidden from the identity. When List Object mode can hide single objects
    (Get-MtAnssiAdListObjectGap), Gap says so too. Reason is the sentence to skip with when a
    search failed. Names are escaped for markdown.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers, DomainControllers and
    Configuration categories.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER Controller
    Optional pre-resolved domain controllers to check for local DFSR settings.

    .EXAMPLE
    Read-MtAnssiAdDfsrPermission -State $adState -DomainDn $domainDn

    Returns the DFSR objects in Object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $context = Get-MtAnssiAdReadContext -State $State
    $subject = 'The permissions of the DFSR objects of SYSVOL'
    $result = [pscustomobject]@{
        Object = @(); Reason = $null; Gap = @(); Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $context
    $result.Note = "$note $($listObject.Note)".Trim()
    $lost = Format-MtAnssiAdControllerGap -DomainController $State.DomainControllers
    $result.Gap = @($lost, $listObject.Gap | Where-Object { $_ })
    try {
        $query = @{
            DomainDn = $DomainDn; Computer = $State.Computers
            DomainController = $State.DomainControllers; Evidence = $State.ProtocolEvidence
        }
        if ($PSBoundParameters.ContainsKey('Controller')) { $query.Controller = $Controller }
        $read = Get-MtAnssiAdDfsrSysvolObject @query
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }

    $result.Object = @($read.Object)
    if (-not $read.ReplicationGroupFound) {
        $result.Gap += 'The replication group Domain System Volume was not found: SYSVOL is not ' +
        'replicated with DFSR, or the group is hidden from the identity that read.'
    }
    $silent = @($read.ControllerWithoutSettings) +
    @(Get-MtAnssiAdUnseenController -State $State -DomainDn $DomainDn)
    if ($silent.Count -gt 0) {
        $shown = foreach ($dn in ($silent | Select-Object -First 3)) { Get-MtSafeMarkdown $dn }
        $result.Gap += 'The DFSR settings of SYSVOL were not found in full below ' +
        "$($silent.Count) domain controllers: $($shown -join '; ')" +
        "$(if ($silent.Count -gt 3) { ', and others' })."
    }
    return $result
}
