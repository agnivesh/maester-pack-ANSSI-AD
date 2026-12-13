function Read-MtAnssiAdGpoPermission {
    <#
    .SYNOPSIS
    Reads the GPOs that apply to privileged accounts, with their permissions, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdPrivilegedGpo for the accounts of the context and the sites of the domain
    controllers (Get-MtAnssiAdPrivilegedSite). Returns Object, Gap, Reason and Note. Gap has a
    sentence for each kind of data that was not assessed: GPOs of another domain, accounts of
    another domain, and containers whose gPLink was not read to its end. Reason is the sentence
    to skip with when a read failed. Names are escaped for markdown.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the DomainControllers category.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Read-MtAnssiAdGpoPermission -State $adState -Context $context

    Returns the GPOs in Object.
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
    $subject = 'The permissions of the GPOs that apply to privileged accounts'
    $result = [pscustomobject]@{
        Object = @(); Reason = $null; Gap = @(); Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    $lost = Format-MtAnssiAdControllerGap -NeedSite -DomainController $State.DomainControllers
    $result.Gap = @($lost, $listObject.Gap | Where-Object { $_ })
    $domainDn = $Context.NamingContext.Domain
    $account = @($Context.Privileged.Account | ForEach-Object { [string]$_.DistinguishedName }) +
    @(Get-MtAnssiAdUnseenController -State $State -DomainDn $domainDn)
    try {
        $read = Get-MtAnssiAdPrivilegedGpo -Account $account -DomainDn $domainDn `
            -SiteDn @(Get-MtAnssiAdPrivilegedSite -DomainDn $domainDn `
                -DomainController $State.DomainControllers) `
            -ProtocolEvidence $State.ProtocolEvidence
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Gpo)
    if ($read.OutsideGpoCount -gt 0) {
        $result.Gap += "$($read.OutsideGpoCount) GPOs of another domain were not assessed."
    }
    if ($read.OutsideAccount.Count -gt 0) {
        $result.Gap += "The GPOs of $($read.OutsideAccount.Count) accounts of another domain " +
        'were not assessed.'
    }
    if ($read.UnreadLink.Count -gt 0) {
        $shown = foreach ($dn in ($read.UnreadLink | Select-Object -First 3)) {
            Get-MtSafeMarkdown $dn
        }
        $result.Gap += "The gPLink of $($read.UnreadLink.Count) containers or sites was not read " +
        "to its end, so more GPOs may apply: $($shown -join '; ')."
    }
    return $result
}
