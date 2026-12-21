function Select-MtAnssiAdAdminCountGap {
    <#
    .SYNOPSIS
    Finds the accounts whose adminCount, as the pack read it, is not 1.

    .DESCRIPTION
    Joins each account to the row the pack read for it, by distinguished name without regard to
    case. Active Directory leaves out an attribute the identity cannot read, so an unset value
    looks like an unreadable one: an account returned without adminCount is reported as 'not set'
    only when the same read returned adminCount for another account.

    Returns Finding (the accounts whose adminCount is not 1, each with an AdminCount property
    added), Unassessed (the accounts the read did not return, or returned without adminCount while
    it returned it for none) and Inferred (the number of findings reported as 'not set').

    .PARAMETER Account
    The accounts of Get-MtAnssiAdProtectedGroupMember.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with adminCount.

    .EXAMPLE
    Select-MtAnssiAdAdminCountGap -Account $members -Row $rows

    Returns Finding, Unassessed and Inferred.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $readable = @($Row | Where-Object { @($_.Attribute['adminCount'])[0] }).Count -gt 0
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Account) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $value = [string]@($read.Attribute.adminCount)[0]
        if (-not $value -and $readable -and $null -ne $read) { $value = 'not set' }
        if (-not $value) {
            $unassessed.Add($item)
        } elseif ($value -ne '1') {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName AdminCount -NotePropertyValue $value -PassThru))
        }
    }
    return [pscustomobject]@{
        Finding    = $finding.ToArray()
        Unassessed = $unassessed.ToArray()
        Inferred   = @($finding | Where-Object { $_.AdminCount -eq 'not set' }).Count
    }
}

function Select-MtAnssiAdOwnedRow {
    <#
    .SYNOPSIS
    Keeps the rows of a search that are, or may be, objects whose owner ANSSI judges.

    .DESCRIPTION
    Keeps the users (computers and managed service accounts have that class too), groups,
    organizational units and GPOs, and the objects without objectClass that may be one of them
    (Test-MtAnssiAdHiddenClassRelevant). Returns Row, these objects, LeftOutCount, the number
    of the other objects without objectClass, and HealthMailboxCount, the number of Exchange health
    mailboxes left out as ANSSI does: an object named HealthMailbox and 32 hexadecimal digits
    directly in CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects of the domain, where
    Exchange creates them. The name alone is no proof: whoever may create a user may give it that
    name, so an object elsewhere is judged.

    .PARAMETER Row
    The objects, as Search-MtAnssiAdLdap returns them with objectClass, objectSid and
    nTSecurityDescriptor.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Select-MtAnssiAdOwnedRow -Row $rows -DomainDn 'DC=contoso,DC=com'

    Returns the rows to judge and the number left out.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $judged = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('user', 'group', 'organizationalUnit', 'groupPolicyContainer'), $ignoreCase)
    $computer = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $hidden = [System.Collections.Generic.List[object]]::new()
    $kept = [System.Collections.Generic.List[object]]::new()
    $leftOut = 0
    $healthPattern = '^CN=HealthMailbox[0-9a-f]{32},CN=Monitoring Mailboxes,' +
    'CN=Microsoft Exchange System Objects,' + [regex]::Escape($DomainDn) + '$'
    $health, $rest = $Row.Where({ [string]$_.DistinguishedName -match $healthPattern }, 'Split')
    foreach ($item in $rest) {
        $class = [string[]]@($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -eq 0) { $hidden.Add($item); continue }
        if ($class -contains 'computer') { $null = $computer.Add($item.DistinguishedName) }
        if ($judged.Overlaps($class)) { $kept.Add($item) }
    }
    foreach ($item in $hidden) {
        $hasSid = $null -ne @($item.Attribute['objectSid'])[0]
        $hasOwner = $null -ne @($item.Attribute['nTSecurityDescriptor'])[0]
        if (Test-MtAnssiAdHiddenClassRelevant -DistinguishedName $item.DistinguishedName `
                -DomainDn $DomainDn -ComputerDn $computer -HasSid:$hasSid -HasOwner:$hasOwner) {
            $kept.Add($item)
        } else { $leftOut++ }
    }
    return [pscustomobject]@{
        Row = $kept.ToArray(); LeftOutCount = $leftOut; HealthMailboxCount = $health.Count
    }
}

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
