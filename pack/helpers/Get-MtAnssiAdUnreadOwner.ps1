function Get-MtAnssiAdUnreadOwner {
    <#
    .SYNOPSIS
    Finds the objects whose owner cannot be judged, and the SID of the forest root domain.

    .DESCRIPTION
    Enterprise Admins (RID 519) is a group of the forest root domain, so an owner with that RID
    is expected only with the SID of that domain (Get-MtAnssiAdForestRoot). When that SID is not
    known, an owner with RID 519 can be neither accepted nor reported. An object that hides its
    class (ClassHidden) may be one that
    ANSSI judges: it counts unless its owner is expected, in which case its class does not
    matter. An object created in the last 7 days is left out, because ANSSI does not judge it;
    one without a creation date is kept.

    Returns ForestRootSid (empty when it is not known), Unread (the objects whose owner was not
    read, or has RID 519 while ForestRootSid is empty, or is not expected while the class is
    hidden) and Note: markdown-safe sentences with their number, how many hide their class and,
    when the root SID was needed, why it is not known; empty for none.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with the Domain and Trusts categories.

    .PARAMETER Object
    The objects, as Search-MtAnssiAdObjectOwner returns them.

    .PARAMETER Now
    The current date in UTC, from which the 7 days are counted.

    .EXAMPLE
    Get-MtAnssiAdUnreadOwner -State $adState -Object $objects -Now $now

    Returns the objects to count as not assessed in Unread.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $result = [pscustomobject]@{ ForestRootSid = ''; Unread = @(); Note = '' }
    $root = Get-MtAnssiAdForestRoot -State $State
    $result.ForestRootSid = $root.Sid
    $rootProblem = Get-MtSafeMarkdown $root.Reason

    $cutoff = $Now.AddDays(-7)
    $old = @($Object | Where-Object { -not ($_.Created -gt $cutoff) })
    $expected = Get-MtAnssiAdExpectedOwnerPattern -ForestRootSid $result.ForestRootSid `
        -DomainSid (Get-MtAnssiAdDomainSid -Domain $State.Domain)
    $unknown = @()
    if ($rootProblem) { $unknown = @($old | Where-Object { $_.OwnerSid -like 'S-1-5-21-*-519' }) }
    $result.Unread = @($old | Where-Object {
            $_.Problem -or ($rootProblem -and $_.OwnerSid -like 'S-1-5-21-*-519') -or
            ($_.ClassHidden -and $_.OwnerSid -notmatch $expected)
        })
    $hidden = @($result.Unread | Where-Object { $_.ClassHidden })
    $result.Note = Format-MtAnssiAdUnreadOwnerNote -Count $result.Unread.Count `
        -HiddenCount $hidden.Count -UnknownCount $unknown.Count -RootProblem $rootProblem
    return $result
}
