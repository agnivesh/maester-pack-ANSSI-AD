function Select-MtAnssiAdProtectedUserGap {
    <#
    .SYNOPSIS
    Finds the privileged user accounts that are not members of Protected Users.

    .DESCRIPTION
    Looks the Protected Users group (RID 525) up by SID and walks its members, nested groups and
    primary groups with Get-MtAnssiAdGroupReach. Returns Finding (the accounts that it does not
    reach), Unassessed and NoGroup. When the domain has no Protected Users group, every account
    is a finding and NoGroup is true. When a member of the group could not be followed, an
    account it does not reach may still be a member through it: those accounts are counted as
    Unassessed instead of reported.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Account
    The privileged user accounts to check.

    .EXAMPLE
    Select-MtAnssiAdProtectedUserGap -Privileged $privileged -Account $users

    Returns Finding, Unassessed and NoGroup.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account
    )

    $group = $Privileged.Index.BySid["$($Privileged.DomainSid)-525"]
    if ($null -eq $group) {
        return [pscustomobject]@{ Finding = $Account; Unassessed = 0; NoGroup = $true }
    }

    $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$group.Item.DistinguishedName) `
        -MemberMap $Privileged.MemberMap -Index $Privileged.Index
    $member = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($hit in $reach.Account) {
        $null = $member.Add([string]$hit.Entry.Item.DistinguishedName)
    }

    $outside = @($Account | Where-Object { -not $member.Contains([string]$_.DistinguishedName) })
    if (@($reach.Unresolved).Count -gt 0) {
        return [pscustomobject]@{ Finding = @(); Unassessed = $outside.Count; NoGroup = $false }
    }
    return [pscustomobject]@{ Finding = $outside; Unassessed = 0; NoGroup = $false }
}
