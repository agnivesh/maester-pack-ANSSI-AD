function Get-MtAnssiAdPermissionContext {
    <#
    .SYNOPSIS
    Finds whose rights are expected on sensitive objects, or says why that is not known.

    .DESCRIPTION
    Shared by the checks of permissions. Lists the privileged accounts and groups
    (Get-MtAnssiAdPrivilegedAccount), finds the SID of the forest root domain
    (Get-MtAnssiAdForestRoot) and builds the trusted set (Get-MtAnssiAdTrustedSid).

    Returns Reason, Privileged, TrustedSid, ForestRootSid, DomainSid, NamingContext (from
    Get-MtAnssiAdNamingContextHead), Principal (the collected users, computers and groups, which
    name the trustees) and Evidence (the connection, for later reads). Reason is the sentence to
    skip with when the privileged accounts cannot be listed at all, or the RootDSE does not name
    the partitions.

    What is not known is kept apart by whom it concerns: TrustGap (Get-MtAnssiAdTrustGap) and
    RootGap, the reason why the forest root domain is not known, decide for each trustee whether
    it may be privileged after all (Get-MtAnssiAdTrusteeDoubt, whose answers are kept in
    DoubtBySid). RootAsked, RootParent and RootLookupNote belong to Add-MtAnssiAdRootTrustee: the
    SIDs looked up, the groups found and the sentence for a failed search. ListGap says why the
    list of privileged accounts may lack some: a check that takes the objects to judge from the
    list must give it to the verdict as a gap, since some of them may be missing, and ListNote
    (SearchNote of Privileged) to its note. BroadNote is the sentence for the result when a
    privileged group holds a group of ordinary accounts.

    A result without a Reason is kept for the run in a variable of the pack's module, with the
    ProtocolEvidence object it was read for and the configuration signature (its DsHeuristics
    value, or that configuration is missing). A later call with the same object gets a copy
    (Copy-MtAnssiAdPermissionContext): the immutable parts are shared, TrustedSid is a new set,
    and DoubtBySid, RootAsked, RootParent and RootLookupNote are new and empty, so the lookups
    of one check cannot leak into the next. Any other object reads again. A result with a Reason
    is not kept, and a call without an evidence object never uses or fills the kept result.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain, Users, Computers, Groups and
    Trusts categories, and Configuration for a check that uses ListGap.

    .EXAMPLE
    $context = Get-MtAnssiAdPermissionContext -State $adState

    Returns the trusted SIDs in $context.TrustedSid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $evidence = $null
    $configKey = '<missing>'
    if ($null -ne $State) {
        try { $evidence = $State.ProtocolEvidence } catch { $evidence = $null }
        try {
            if ($null -ne $State.Configuration) {
                $configKey = [string]$State.Configuration.DsHeuristics
            }
        } catch { $configKey = '<missing>' }
    }
    $cache = $script:MtAnssiAdPermissionCache
    if ($null -ne $cache -and $null -ne $evidence -and $cache.Key -eq $configKey -and
        [object]::ReferenceEquals($cache.Evidence, $evidence)) {
        Write-Verbose 'Permission context taken from this run.'
        return Copy-MtAnssiAdPermissionContext -Context $cache.Data
    }

    $result = [pscustomobject]@{
        Reason = $null; Privileged = $null; TrustedSid = $null; ForestRootSid = ''
        DomainSid = ''; NamingContext = $null; TrustGap = $null; RootGap = ''; ListGap = ''
        ListNote = ''
        BroadNote = ''; DoubtBySid = @{}; Principal = @(); Evidence = $State.ProtocolEvidence
        RootAsked = [System.Collections.Generic.HashSet[string]]::new()
        RootParent = @{}; RootLookupNote = ''
    }
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $State
    $result.Reason = $privileged.Reason
    if ($result.Reason) { return $result }

    try {
        $result.NamingContext = Get-MtAnssiAdNamingContextHead -RootDse $State.RootDSE
    } catch {
        $result.Reason = $_.Exception.Message
        return $result
    }
    $trust = Get-MtAnssiAdTrustFact -Privileged $privileged -State $State `
        -DomainDn $result.NamingContext.Domain
    $result.Reason = $trust.Reason
    if ($result.Reason) { return $result }

    $result.ListGap = Format-MtAnssiAdUnresolvedNote -Privileged $privileged
    $result.ListNote = $privileged.SearchNote
    $root = Get-MtAnssiAdForestRoot -State $State
    $result.ForestRootSid = $root.Sid
    if (-not $root.Sid) {
        $result.RootGap = "$($root.Reason) The default rights of its administrators cannot be " +
        'told from others: run the test against the forest root domain too.'
    }

    $result.Privileged = $privileged
    $result.DomainSid = $privileged.DomainSid
    $result.Principal = @($State.Users) + @($State.Computers) + @($State.Groups)
    $result.TrustedSid = Get-MtAnssiAdTrustedSid -Reach $trust.Reach -DomainSid $result.DomainSid `
        -ForestRootSid $result.ForestRootSid
    $result.TrustGap = $trust.Gap
    $result.BroadNote = Format-MtAnssiAdBroadNote -Broad $trust.Reach.Broad `
        -Principal $result.Principal
    if ($null -ne $evidence) {
        $script:MtAnssiAdPermissionCache = [pscustomobject]@{
            Evidence = $evidence; Key = $configKey; Data = $result }
        return Copy-MtAnssiAdPermissionContext -Context $result
    }
    return $result
}
