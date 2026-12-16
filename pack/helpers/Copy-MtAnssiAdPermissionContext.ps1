function Copy-MtAnssiAdPermissionContext {
    <#
    .SYNOPSIS
    Copies the result of Get-MtAnssiAdPermissionContext with fresh per-check lookup state.

    .DESCRIPTION
    The immutable parts (Reason, Privileged, ForestRootSid, DomainSid, NamingContext, TrustGap,
    RootGap, ListGap, ListNote, BroadNote and Evidence) are copied; Privileged is copied with
    Copy-MtAnssiAdPrivilegedAccount and TrustedSid is a new set holding the same SIDs, so a check
    that trusts more SIDs (Add-MtAnssiAdRootTrustee) does not change the kept result. DoubtBySid,
    RootAsked and RootParent are new and empty, and RootLookupNote is empty: the answers a check
    looks up while it runs (Get-MtAnssiAdRightDoubt, Add-MtAnssiAdRootTrustee) stay in its own
    copy and cannot leak into the next check of the run. RootAsked keeps the case-sensitive
    comparer of the context as built today.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    $copy = Copy-MtAnssiAdPermissionContext -Context $context

    Returns a copy of $context with empty DoubtBySid, RootAsked and RootParent.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Context
    )

    $copy = $Context.PSObject.Copy()
    $copy.DoubtBySid = @{}
    $copy.RootAsked = [System.Collections.Generic.HashSet[string]]::new()
    $copy.RootParent = @{}
    $copy.RootLookupNote = ''
    if ($null -ne $copy.TrustedSid) {
        $copy.TrustedSid = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@($copy.TrustedSid), [System.StringComparer]::OrdinalIgnoreCase)
    }
    if ($null -ne $copy.Principal) { $copy.Principal = @($copy.Principal) }
    $copy.Privileged = Copy-MtAnssiAdPrivilegedAccount -Privileged $copy.Privileged
    return $copy
}
