function Search-MtAnssiAdCriticalTarget {
    <#
    .SYNOPSIS
    Reads one critical object with its owner and DACL, giving nothing when it is hidden.

    .DESCRIPTION
    Runs Search-MtAnssiAdObjectSecurity for one target of Get-MtAnssiAdCriticalTarget. When the
    search answers noSuchObject (Test-MtAnssiAdNoSuchObject), the base searched is missing or
    hidden from the identity that reads, which is what ANSSI-AD-005 reports: nothing is
    returned, as for an object the search does not find. Any other error is thrown again.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Target
    One object of Get-MtAnssiAdCriticalTarget, with SearchBase, Scope and Filter.

    .EXAMPLE
    Search-MtAnssiAdCriticalTarget -Evidence $evidence -Target $target

    Returns the object read, or nothing when it is missing or hidden.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [object] $Target
    )

    try {
        return @(Search-MtAnssiAdObjectSecurity -Evidence $Evidence -SearchBase $Target.SearchBase `
                -Scope $Target.Scope -Filter $Target.Filter)
    } catch {
        if (Test-MtAnssiAdNoSuchObject -ErrorRecord $_) { return @() }
        throw
    }
}
