function Select-MtAnssiAdProtectedUserGap {
    <#
    .SYNOPSIS
    Finds the privileged user accounts that are not members of Protected Users.

    .DESCRIPTION
    Looks the Protected Users group (RID 525) up by SID and walks its members, nested groups and
    primary groups with Get-MtAnssiAdGroupReach, through security groups only
    (Select-MtAnssiAdTokenMemberMap): a distribution group does not enter the token. Returns
    Finding (the accounts that it does not reach), Unassessed and Doubt (what to add to a failing
    result, or '').

    The accounts are counted as Unassessed instead of reported when they may be members after all:
    a member of the group could not be followed, the group or one nested in it has members that
    only memberOf shows (distribution groups aside: they never protect anyone), the type of a
    nested group was not read, or the group was not found while groups were returned without their
    SID. Without such a sign an absent group makes every account a finding. A group returned
    without members does too, and Doubt says that it may be unreadable; Doubt also names the
    nested groups without members.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Account
    The privileged user accounts to check.

    .EXAMPLE
    Select-MtAnssiAdProtectedUserGap -Privileged $privileged -Account $users

    Returns Finding, Unassessed and Doubt.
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
        if ($Privileged.Index.NoSidGroup.Count -gt 0) {
            return [pscustomobject]@{ Finding = @(); Unassessed = $Account.Count; Doubt = '' }
        }
        return [pscustomobject]@{
            Finding = $Account; Unassessed = 0; Doubt = ' No Protected Users group was found.'
        }
    }

    $groupDn = [string]$group.Item.DistinguishedName
    $tokenMap = Select-MtAnssiAdTokenMemberMap -MemberMap $Privileged.MemberMap `
        -Index $Privileged.Index
    $reach = Get-MtAnssiAdGroupReach -GroupDn $groupDn -MemberMap $tokenMap `
        -Index $Privileged.Index
    $member = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($hit in $reach.Account) {
        $null = $member.Add([string]$hit.Entry.Item.DistinguishedName)
    }

    $outside = @($Account | Where-Object { -not $member.Contains([string]$_.DistinguishedName) })
    $walked = @($reach.Group | Where-Object {
            (Get-MtAnssiAdGroupTokenState -Group $Privileged.Index.ByDn[$_].Item) -ne 'No' })
    $hidden = Format-MtAnssiAdHiddenMemberGap -Privileged $Privileged -Group $walked
    if (@($reach.Unresolved).Count -gt 0 -or $hidden) {
        return [pscustomobject]@{ Finding = @(); Unassessed = $outside.Count; Doubt = '' }
    }
    $doubt = ' ' + (Format-MtAnssiAdEmptyNestedNote -Privileged $Privileged -Root $groupDn `
            -Group $walked)
    if ($Privileged.NoMember.Contains($groupDn)) {
        $doubt = ' Protected Users returned no member: it is empty, or the identity cannot read ' +
        'its members.'
    }
    return [pscustomobject]@{ Finding = $outside; Unassessed = 0; Doubt = $doubt.TrimEnd() }
}
