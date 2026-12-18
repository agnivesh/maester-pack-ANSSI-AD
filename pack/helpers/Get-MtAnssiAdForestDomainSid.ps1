function Get-MtAnssiAdForestDomainSid {
    <#
    .SYNOPSIS
    Lists the SIDs of the domains of the forest, from the cross-references of the configuration
    partition.

    .DESCRIPTION
    The Partitions container holds a crossRef object for each partition. Those of the domains have
    the FLAG_CR_NTDS_DOMAIN bit (2) in systemFlags, and their nCName refers to the domain, which
    the search returns with its SID (Search-MtAnssiAdDnReference). The SID of the scanned domain
    is always part of the list.

    Returns Sid, the domain SIDs read, and Reason, why the list may be incomplete: empty when the
    cross-references were read, the error otherwise. A SID that is not a domain SID is left out,
    and a reference without one, no cross-reference at all, or an unknown SID of the scanned
    domain also give a Reason.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain category; RootDSE gives the
    configuration partition.

    .EXAMPLE
    (Get-MtAnssiAdForestDomainSid -State $adState).Sid

    Returns S-1-5-21-1-2-3 and the SIDs of the other domains of the forest.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    $own = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $result = [pscustomobject]@{ Sid = @($own | Where-Object { $_ }); Reason = '' }
    $configuration = [string]$State.RootDSE.ConfigurationNamingContext
    if (-not $configuration) {
        $result.Reason = 'the RootDSE does not name the configuration partition'
        return $result
    }
    try {
        $rows = @(Search-MtAnssiAdDnReference -Evidence $State.ProtocolEvidence -Scope OneLevel `
                -SearchBase "CN=Partitions,$configuration" -Attribute 'nCName' `
                -Filter '(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))')
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $result.Reason = "the cross-references of the domains could not be read ($message)"
        return $result
    }
    $found = @($rows.Reference | ForEach-Object { $_.Sid } |
            Where-Object { $_ -match '^S-1-5-21-\d+-\d+-\d+$' })
    $unusable = @($rows.Reference | Where-Object { $_.Sid -notin $found }).Count +
    @($rows | Where-Object { @($_.Reference).Count -eq 0 }).Count
    if ($rows.Count -eq 0 -or $unusable -gt 0 -or -not $own) {
        $result.Reason = 'a cross-reference of a domain came back without a usable SID'
    }
    $result.Sid = @($result.Sid + $found | Sort-Object -Unique)
    return $result
}
