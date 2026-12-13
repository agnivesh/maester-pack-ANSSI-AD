function Get-MtAnssiAdTrustFact {
    <#
    .SYNOPSIS
    Gathers who is in the privileged groups and what is not known about it.

    .DESCRIPTION
    Completes the index with what only the pack reads (Add-MtAnssiAdPackReadGroup), walks the
    privileged groups (Get-MtAnssiAdTrustedReach) and sorts the gaps (Get-MtAnssiAdTrustGap).
    Returns Reach, Gap and Reason, the sentence to skip with when a search failed.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdTrustFact -Privileged $privileged -State $adState -DomainDn 'DC=contoso,DC=com'

    Returns the three properties.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [string] $DomainDn
    )

    $result = [pscustomobject]@{ Reason = $null; Reach = $null; Gap = $null }
    try {
        Add-MtAnssiAdPackReadGroup -Privileged $Privileged -Evidence $State.ProtocolEvidence
        $result.Reach = Get-MtAnssiAdTrustedReach -Privileged $Privileged
        $result.Gap = Get-MtAnssiAdTrustGap -Privileged $Privileged -Reach $result.Reach `
            -Domain $State.Domain -DomainDn $DomainDn -Evidence $State.ProtocolEvidence
    } catch {
        $reader = Get-MtAnssiAdReadContext -State $State
        $result.Reason = (Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -Subject 'The groups that Maester did not return in full' `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
    }
    return $result
}
