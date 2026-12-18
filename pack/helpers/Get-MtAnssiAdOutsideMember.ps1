function Get-MtAnssiAdOutsideMember {
    <#
    .SYNOPSIS
    Classifies by SID the members of the privileged groups that are not objects of this domain.

    .DESCRIPTION
    A member that is not among the users, computers and groups Maester returned is an object of
    another domain or forest, a foreign security principal, or an object that was not returned.
    Finds them (Get-MtAnssiAdOutsideCandidate), reads the SID of each
    (Read-MtAnssiAdMemberReference) and the SIDs of the domains of the
    forest (Get-MtAnssiAdForestDomainSid), and decides by SID, never by name:

    - Origin 'Foreign': a domain SID (S-1-5-21) that is not that of a domain of the forest.
    - Origin 'Forest': the SID of another domain of the forest. Default is true for the Enterprise
      Admins of the forest root (its SID followed by 519) in a child domain.
    - Origin 'Domain': the SID of the scanned domain, an object Maester did not return.
    - Origin 'Unknown': no SID was read, the SID is not a domain SID, or the domains of the forest
      could not be read, so a domain SID of another domain cannot be placed. Reason says why.

    Returns Member (DistinguishedName, Sid, Origin, Default, Group the names of the groups that
    list it, Reason) and Failure, the error when the SIDs could not be read; every candidate is
    then Unknown. The list holds only candidates: none when every member is in the index.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with Group, MemberMap and Index.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    (Get-MtAnssiAdOutsideMember -Privileged $privileged -State $adState).Member

    Returns the members of other domains and forests, each with its origin.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State
    )

    $result = [pscustomobject]@{ Member = @(); Failure = '' }
    $groupsOf = Get-MtAnssiAdOutsideCandidate -Privileged $Privileged
    if ($groupsOf.Count -eq 0) { return $result }

    $sidByDn = @{}
    try {
        $read = Read-MtAnssiAdMemberReference -Result $Privileged -Member @($groupsOf.Keys) `
            -Evidence $State.ProtocolEvidence
        foreach ($item in $read) { $sidByDn[[string]$item.DistinguishedName] = [string]$item.Sid }
    } catch {
        $result.Failure = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
    }
    $forest = Get-MtAnssiAdForestDomainSid -State $State
    $rootSid = ''
    if (Test-MtAnssiAdChildDomain -Domain $State.Domain) {
        $rootSid = (Get-MtAnssiAdForestRoot -State $State).Sid
    }
    $own = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $result.Member = @(foreach ($dn in $groupsOf.Keys | Sort-Object) {
            $member = [pscustomobject]@{
                DistinguishedName = $dn; Sid = $sidByDn[$dn]
                Group = @($groupsOf[$dn] | Sort-Object -Unique)
                Origin = 'Unknown'; Default = $false; Reason = ''
            }
            Resolve-MtAnssiAdMemberOrigin -Member $member -ForestSid $forest -OwnSid $own `
                -RootSid $rootSid
        })
    return $result
}
