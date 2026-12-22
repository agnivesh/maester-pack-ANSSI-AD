function Get-MtAnssiAdDcSyncAceSpec {
    <#
    .SYNOPSIS
    Returns the DCSync-related rights and label covered by an ACE on the domain root, if any.

    .DESCRIPTION
    Matches non-InheritOnly Allow or Deny ACEs for GenericAll (0x10000000 or 0xF01FF on '' or
    domainDNS), AllExtendedRights (0x100 on ''), DS-Replication-Get-Changes (1131f6aa), or
    DS-Replication-Get-Changes-All (1131f6ad). GenericAll and AllExtendedRights expand to both
    GetChanges and GetChangesAll so earlier specific denies cancel only the denied right.

    .PARAMETER Ace
    The access control entry to inspect.

    .EXAMPLE
    Get-MtAnssiAdDcSyncAceSpec -Ace $entry

    Returns Label and Rights, or $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace
    )

    $domainGuid = '19195a5b-6da0-11d0-afd3-00c04fd930c9'
    $allRights = [string[]]@('GetChanges', 'GetChangesAll')
    $isFull = (($Ace.Mask -band [uint32]0x10000000) -eq [uint32]0x10000000) -or
        (($Ace.Mask -band [uint32]0xF01FF) -eq [uint32]0xF01FF)
    if ($isFull -and $Ace.ObjectType -in @('', $domainGuid)) {
        return [pscustomobject]@{ Label = 'GenericAll'; Rights = $allRights }
    }
    if (($Ace.Mask -band [uint32]0x100) -ne [uint32]0x100) { return $null }
    if ($Ace.ObjectType -eq '') {
        return [pscustomobject]@{ Label = 'AllExtendedRights'; Rights = $allRights }
    }
    $byGuid = @{
        '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'GetChanges'
        '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'GetChangesAll'
    }
    $name = $byGuid[[string]$Ace.ObjectType]
    if ($name) {
        return [pscustomobject]@{ Label = $name; Rights = [string[]]@($name) }
    }
    return $null
}

function Test-MtAnssiAdDcSyncExcludedUser {
    <#
    .SYNOPSIS
    Tells whether a directory index entry is excluded from DCSync SPN evaluation.

    .DESCRIPTION
    Excludes non-user entries (computers, DCs/RODCs, groups) and built-in KDC service accounts
    (krbtgt with RID 502 and RODC krbtgt_<number> accounts).

    .PARAMETER Entry
    Directory index entry from Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Test-MtAnssiAdDcSyncExcludedUser -Entry $entry

    Returns $true when the entry should be excluded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry
    )

    if ($Entry.Kind -ne 'User') { return $true }
    if ([string]$Entry.Sid -match '-502$') { return $true }
    return ([string]$Entry.Item.SamAccountName -match '^krbtgt(_\d+)?$')
}

function Get-MtAnssiAdDcSyncSecurityMemberMap {
    <#
    .SYNOPSIS
    Returns a group membership map excluding distribution groups.

    .DESCRIPTION
    Distribution groups do not confer security permissions in Active Directory, either directly or
    when nested inside a security group. Filters them out so Get-MtAnssiAdGroupReach only walks
    security-enabled groups.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER MemberMap
    Optional membership map to filter instead of Privileged.MemberMap.

    .EXAMPLE
    Get-MtAnssiAdDcSyncSecurityMemberMap -Privileged $privileged

    Returns a hashtable mapping security group DNs to non-distribution member DNs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged,

        [AllowNull()]
        [hashtable] $MemberMap = $null
    )

    $sourceMap = if ($null -ne $MemberMap) { $MemberMap } else { $Privileged.MemberMap }
    $filtered = @{}
    $byDn = $Privileged.Index.ByDn
    foreach ($key in $sourceMap.Keys) {
        $groupEntry = $byDn[$key]
        if ($null -ne $groupEntry -and $groupEntry.Kind -eq 'Group' -and
            $groupEntry.Item.GroupCategory -eq 'Distribution') {
            continue
        }
        if ($null -eq $sourceMap[$key]) { continue }
        $filtered[$key] = @($sourceMap[$key] | Where-Object {
                $m = $byDn[$_]
                $null -eq $m -or $m.Kind -ne 'Group' -or
                $m.Item.GroupCategory -ne 'Distribution'
            })
    }
    return $filtered
}

function Resolve-MtAnssiAdDcSyncSidTarget {
    <#
    .SYNOPSIS
    Resolves a trustee SID to eligible user entries, source label, and unresolved references.

    .DESCRIPTION
    Resolves Authenticated Users (S-1-5-11) and Everyone (S-1-1-0) to all eligible users,
    security groups (including Users and Domain Users) via Get-MtAnssiAdGroupReach on the
    security-only membership map, and individual users directly. Excludes distribution groups,
    MSAs/gMSAs, and child-domain forest-root Enterprise Admins.

    .PARAMETER Sid
    The trustee SID from an ACE.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER SecurityMemberMap
    Membership map filtered to security-enabled groups.

    .PARAMETER AllUsers
    All eligible user index entries.

    .PARAMETER ServiceAccount
    Sid and Dn HashSets for MSAs/gMSAs.

    .PARAMETER RootEaSid
    Forest-root Enterprise Admins SID in a child domain, or $null.

    .EXAMPLE
    Resolve-MtAnssiAdDcSyncSidTarget -Sid $sid -Privileged $privileged `
        -SecurityMemberMap $secMap -AllUsers $allUsers -ServiceAccount $svc -RootEaSid $ea

    Returns Users, Source, UnresolvedDn, and UnresolvedSid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Sid,
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [hashtable] $SecurityMemberMap,
        [AllowEmptyCollection()] [object[]] $AllUsers = @(),
        [Parameter(Mandatory)] [object] $ServiceAccount,
        [AllowNull()] [string] $RootEaSid = $null
    )

    $broad = @{ 'S-1-5-11' = 'Authenticated Users'; 'S-1-1-0' = 'Everyone' }
    if ($broad.ContainsKey($Sid)) {
        return [pscustomobject]@{
            Users = $AllUsers; Source = $broad[$Sid]
            UnresolvedDn = @(); UnresolvedSid = $null
        }
    }
    $entry = $Privileged.Index.BySid[$Sid]
    if ($null -eq $entry) {
        $unres = if (-not $ServiceAccount.Sid.Contains($Sid) -and $Sid -ne $RootEaSid) {
            $Sid
        } else { $null }
        return [pscustomobject]@{
            Users = @(); Source = ''; UnresolvedDn = @(); UnresolvedSid = $unres
        }
    }
    if ($entry.Kind -eq 'Group') {
        if ($entry.Item.GroupCategory -eq 'Distribution') {
            return [pscustomobject]@{
                Users = @(); Source = ''; UnresolvedDn = @(); UnresolvedSid = $null
            }
        }
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$entry.Item.DistinguishedName) `
            -MemberMap $SecurityMemberMap -Index $Privileged.Index
        $users = @($reach.Account | ForEach-Object { $_.Entry } |
                Where-Object { -not (Test-MtAnssiAdDcSyncExcludedUser -Entry $_) })
        $unresDn = @($reach.Unresolved | Where-Object { -not $ServiceAccount.Dn.Contains($_) })
        return [pscustomobject]@{
            Users = $users; Source = [string]$entry.Item.Name
            UnresolvedDn = $unresDn; UnresolvedSid = $null
        }
    }
    $users = if (Test-MtAnssiAdDcSyncExcludedUser -Entry $entry) { @() } else { @($entry) }
    return [pscustomobject]@{
        Users = $users; Source = 'Direct ACE'; UnresolvedDn = @(); UnresolvedSid = $null
    }
}

function Merge-MtAnssiAdDcSyncUserState {
    <#
    .SYNOPSIS
    Applies an Allow or Deny replication ACE to a user's per-DACL evaluation state.

    .DESCRIPTION
    Evaluates ACEs in canonical DACL order per user. Deny ACEs block any right not yet granted;
    Allow ACEs grant any right not yet denied and record the display right and source.

    .PARAMETER Table
    Hashtable keyed by user DistinguishedName.

    .PARAMETER Entry
    Eligible user index entry.

    .PARAMETER AceType
    'Allow' or 'Deny'.

    .PARAMETER Spec
    Object with Label and Rights from Get-MtAnssiAdDcSyncAceSpec.

    .PARAMETER Source
    Group name or 'Direct ACE'.

    .EXAMPLE
    Merge-MtAnssiAdDcSyncUserState -Table $byDn -Entry $u -AceType 'Allow' `
        -Spec $spec -Source 'Domain Admins'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string] $AceType,
        [Parameter(Mandatory)] [object] $Spec,
        [AllowEmptyString()] [string] $Source = ''
    )

    $dn = [string]$Entry.Item.DistinguishedName
    if (-not $Table.ContainsKey($dn)) {
        $cmp = [System.StringComparer]::OrdinalIgnoreCase
        $Table[$dn] = [pscustomobject]@{
            Entry   = $Entry
            Granted = [System.Collections.Generic.HashSet[string]]::new($cmp)
            Denied  = [System.Collections.Generic.HashSet[string]]::new($cmp)
            Rights  = [System.Collections.Generic.HashSet[string]]::new($cmp)
            Source  = [System.Collections.Generic.HashSet[string]]::new($cmp)
        }
    }
    $state = $Table[$dn]
    if ($AceType -eq 'Deny') {
        foreach ($r in $Spec.Rights) {
            if (-not $state.Granted.Contains($r)) { $null = $state.Denied.Add($r) }
        }
        return
    }
    $added = @($Spec.Rights | Where-Object { -not $state.Denied.Contains($_) })
    if ($added.Count -eq 0) { return }
    foreach ($r in $added) { $null = $state.Granted.Add($r) }
    $isBroadLabel = $Spec.Label -in @('GenericAll', 'AllExtendedRights')
    if ($isBroadLabel -and $added.Count -eq 2) {
        $null = $state.Rights.Add($Spec.Label)
    } else {
        foreach ($r in $added) { $null = $state.Rights.Add($r) }
    }
    $null = $state.Source.Add($Source)
}

function Format-MtAnssiAdDcSyncGapNote {
    <#
    .SYNOPSIS
    Formats completeness gaps for the DCSync SPN check.

    .DESCRIPTION
    Returns a markdown-safe note when DCSync trustees or group members could not be resolved,
    when ListObject mode may hide objects, when primaryGroupID values could not be read, or
    when the privileged account list has completeness gaps.

    .PARAMETER Unresolved
    Unresolved trustee SIDs or member distinguished names.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Gap
    Additional gap sentences, such as from Get-MtAnssiAdKnownRootGroup.

    .EXAMPLE
    Format-MtAnssiAdDcSyncGapNote -Unresolved $unresolved -Privileged $privileged

    Returns the gap note, or an empty string when complete.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [string[]] $Unresolved = @(),
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowEmptyCollection()] [string[]] $Gap = @()
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Unresolved.Count -gt 0) {
        $shown = @($Unresolved | Select-Object -First 3 |
            ForEach-Object { Get-MtSafeMarkdown $_ })
        $more = if ($Unresolved.Count -gt 3) { ', and others' } else { '' }
        $parts.Add("$($Unresolved.Count) DCSync trustee(s) or group member(s) could not be " +
            "resolved ($($shown -join '; ')$more).")
    }
    if ($Privileged.ListObjectGap) { $parts.Add([string]$Privileged.ListObjectGap) }
    if ($Privileged.UnknownPrimaryGroup -gt 0) {
        $parts.Add("$($Privileged.UnknownPrimaryGroup) account(s) had an unreadable " +
            'primaryGroupID.')
    }
    foreach ($item in (@($Privileged.Gap) + @($Gap))) {
        if ($item) { $parts.Add([string]$item) }
    }
    return ($parts -join ' ').Trim()
}

function Select-MtAnssiAdDcSyncSpnFinding {
    <#
    .SYNOPSIS
    Filters aggregated user records to those with effective DCSync rights and an SPN.

    .DESCRIPTION
    Selects users holding both GetChanges and GetChangesAll (including via GenericAll or
    AllExtendedRights) who have at least one servicePrincipalName, sorted by SamAccountName.

    .PARAMETER Record
    Aggregated user records from Get-MtAnssiAdDcSyncSpnAccount.

    .EXAMPLE
    Select-MtAnssiAdDcSyncSpnFinding -Record $byDn.Values

    Returns finding objects for the report table.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowEmptyCollection()] [object[]] $Record = @()
    )

    $findings = foreach ($rec in $Record) {
        $hasPair = $rec.Granted.Contains('GetChanges') -and $rec.Granted.Contains('GetChangesAll')
        $spns = @($rec.Entry.Item.ServicePrincipalName | Where-Object { $_ })
        if (-not $hasPair -or $spns.Count -eq 0) { continue }
        [pscustomobject]@{
            SamAccountName       = [string]$rec.Entry.Item.SamAccountName
            Enabled              = $rec.Entry.Item.Enabled
            ServicePrincipalName = [string[]]$spns
            Rights               = [string[]]@($rec.Rights | Sort-Object)
            Source               = [string[]]@($rec.Source | Sort-Object)
            PasswordLastSet      = $rec.Entry.Item.PasswordLastSet
            LastLogonDate        = $rec.Entry.Item.LastLogonDate
        }
    }
    return @($findings | Sort-Object -Property SamAccountName)
}

function Get-MtAnssiAdDcSyncServiceAccountSet {
    <#
    .SYNOPSIS
    Builds case-insensitive SID and DN sets for managed service accounts (MSAs and gMSAs).

    .DESCRIPTION
    Returns Sid and Dn HashSets from State.ServiceAccounts so managed service accounts in
    replication groups or ACEs are excluded cleanly without being flagged as unresolved.

    .PARAMETER ServiceAccount
    Objects from State.ServiceAccounts.

    .EXAMPLE
    Get-MtAnssiAdDcSyncServiceAccountSet -ServiceAccount $adState.ServiceAccounts

    Returns an object with Sid and Dn HashSets.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $ServiceAccount = @()
    )

    $sids = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $dns = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $ServiceAccount) {
        if ($item.DistinguishedName) { $null = $dns.Add([string]$item.DistinguishedName) }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $item.Sid
        if ($sid) { $null = $sids.Add($sid) }
    }
    return [pscustomobject]@{ Sid = $sids; Dn = $dns }
}

function Get-MtAnssiAdDcSyncRootEaSid {
    <#
    .SYNOPSIS
    Returns the forest root Enterprise Admins SID (<forest root SID>-519) in a child domain.

    .DESCRIPTION
    Returns $null in the forest root domain or when the forest root SID cannot be read.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdDcSyncRootEaSid -State $adState

    Returns '<forestSid>-519' in a child domain, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    if (-not (Test-MtAnssiAdChildDomain -Domain $State.Domain)) { return $null }
    try {
        $rootSid = Read-MtAnssiAdRootPartitionSid -RootDse $State.RootDSE `
            -Evidence $State.ProtocolEvidence
        if ($rootSid) { return "$rootSid-519" }
    } catch {
        Write-Verbose "Could not read forest root SID: $($_.Exception.Message)"
    }
    return $null
}

function Get-MtAnssiAdDcSyncTrusteeGroupDn {
    <#
    .SYNOPSIS
    Returns unique distinguished names of non-distribution security groups in DCSync ACEs.

    .DESCRIPTION
    Collects the distinguished name of every security-enabled group referenced by a non-InheritOnly
    Allow or Deny DCSync ACE on the domain root.

    .PARAMETER Ace
    The ACEs of the domain naming context root.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdDcSyncTrusteeGroupDn -Ace $Ace -Privileged $Privileged

    Returns an array of group distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Ace = @(),
        [Parameter(Mandatory)] [object] $Privileged
    )

    $dns = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Ace) {
        if ($entry.InheritOnly -or $entry.Type -notin @('Allow', 'Deny')) { continue }
        if ($null -eq (Get-MtAnssiAdDcSyncAceSpec -Ace $entry)) { continue }
        $item = $Privileged.Index.BySid[[string]$entry.Sid]
        if ($null -ne $item -and $item.Kind -eq 'Group' -and
            $item.Item.GroupCategory -ne 'Distribution') {
            $null = $dns.Add([string]$item.Item.DistinguishedName)
        }
    }
    return [string[]]@($dns)
}

function Expand-MtAnssiAdDcSyncGroupMap {
    <#
    .SYNOPSIS
    Clones the privileged member map and expands custom DCSync trustee groups via memberOf.

    .DESCRIPTION
    Read-MtAnssiAdGroupMemberMap only runs memberOf recovery for ANSSI privileged walk roots.
    This helper runs Expand-MtAnssiAdGroupMember for non-distribution security groups granted
    or denied DCSync rights on the domain root before filtering out distribution groups, and
    reports groups with HiddenCount above 0 or read failures as unresolved.

    .PARAMETER Ace
    The ACEs of the domain naming context root.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    State returned by Get-MtADDomainState.

    .EXAMPLE
    Expand-MtAnssiAdDcSyncGroupMap -Ace $Ace -Privileged $Privileged -State $State

    Returns MemberMap and UnresolvedDn.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Ace = @(),
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State
    )

    $rawMap = @{}
    foreach ($key in $Privileged.MemberMap.Keys) {
        $rawMap[$key] = $Privileged.MemberMap[$key]
    }
    $groupDns = @(Get-MtAnssiAdDcSyncTrusteeGroupDn -Ace $Ace -Privileged $Privileged)
    $unresDn = [System.Collections.Generic.List[string]]::new()
    if ($groupDns.Count -gt 0 -and $null -ne $State.ProtocolEvidence) {
        try {
            $hidden = Expand-MtAnssiAdGroupMember -Evidence $State.ProtocolEvidence `
                -GroupDn $groupDns -MemberMap $rawMap
            foreach ($dn in $hidden.Keys) {
                if ([int]$hidden[$dn] -gt 0) { $unresDn.Add([string]$dn) }
            }
        } catch {
            Write-Verbose "Could not expand DCSync group membership: $($_.Exception.Message)"
            foreach ($dn in $groupDns) { $unresDn.Add([string]$dn) }
        }
    }
    return [pscustomobject]@{
        MemberMap    = $rawMap
        UnresolvedDn = @($unresDn)
    }
}

function Add-MtAnssiAdDcSyncConditionalGap {
    <#
    .SYNOPSIS
    Records unresolved references for a conditional Allow ACE without granting DCSync rights.

    .DESCRIPTION
    When a conditional callback Allow ACE resolves to users with an SPN, records their DNs as
    unresolved so GapNote surfaces the incomplete evaluation without causing a false Fail. When
    no users resolve and no unresolved SID was recorded, records the trustee SID.

    .PARAMETER Target
    Result of Resolve-MtAnssiAdDcSyncSidTarget.

    .PARAMETER Sid
    Trustee SID from the conditional Allow ACE.

    .PARAMETER UnresolvedDn
    List of unresolved distinguished names to append to.

    .PARAMETER UnresolvedSid
    List of unresolved SIDs to append to.

    .EXAMPLE
    Add-MtAnssiAdDcSyncConditionalGap -Target $target -Sid $entry.Sid `
        -UnresolvedDn $unresolvedDn -UnresolvedSid $unresolvedSid
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Target,

        [Parameter(Mandatory)]
        [string] $Sid,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]] $UnresolvedDn,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]] $UnresolvedSid
    )

    $spnUsers = @($Target.Users | Where-Object {
            @($_.Item.ServicePrincipalName | Where-Object { $_ }).Count -gt 0
        })
    if ($spnUsers.Count -gt 0) {
        foreach ($u in $spnUsers) { $UnresolvedDn.Add([string]$u.Item.DistinguishedName) }
    } elseif ($Target.Users.Count -eq 0 -and -not $Target.UnresolvedSid) {
        $UnresolvedSid.Add($Sid)
    }
}

function Get-MtAnssiAdDcSyncSpnAccount {
    <#
    .SYNOPSIS
    Finds user accounts with effective DCSync permissions and a service principal name.

    .DESCRIPTION
    Evaluates the ordered DACL of the domain naming context root per eligible user account,
    resolving broad built-in SIDs (Authenticated Users, Everyone) and security-enabled group
    memberships (including Users, Domain Users, nested security groups, and primaryGroupID).
    Expands GenericAll and AllExtendedRights to GetChanges and GetChangesAll before applying
    per-user Deny ACEs. Excludes computers, MSAs/gMSAs, krbtgt/krbtgt_* accounts, distribution
    groups, and child-domain forest-root Enterprise Admins, and tracks remaining unresolved
    trustees, group members, and privileged-list gaps for fail-closed handling.

    .PARAMETER Ace
    The ACEs of the domain naming context root from Read-MtAnssiAdDomainObjectAce.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    State returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdDcSyncSpnAccount -Ace $read.Ace -Privileged $privileged -State $adState

    Returns Finding, Unresolved, and GapNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Ace = @(),
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State
    )

    $byDn = @{}
    $targetCache = @{}
    $unresolvedSid = [System.Collections.Generic.List[string]]::new()
    $unresolvedDn = [System.Collections.Generic.List[string]]::new()
    $ignored = @('', 'S-1-5-9', 'S-1-5-18')
    $svc = Get-MtAnssiAdDcSyncServiceAccountSet -ServiceAccount $State.ServiceAccounts
    $rootEaSid = Get-MtAnssiAdDcSyncRootEaSid -State $State
    $expanded = Expand-MtAnssiAdDcSyncGroupMap -Ace $Ace -Privileged $Privileged -State $State
    foreach ($uDn in $expanded.UnresolvedDn) { $unresolvedDn.Add($uDn) }
    $secMap = Get-MtAnssiAdDcSyncSecurityMemberMap -Privileged $Privileged `
        -MemberMap $expanded.MemberMap
    $allUsers = @($Privileged.Index.ByDn.Values |
            Where-Object { -not (Test-MtAnssiAdDcSyncExcludedUser -Entry $_) })

    foreach ($entry in $Ace) {
        if ($entry.InheritOnly -or $entry.Sid -in $ignored) { continue }
        if ($entry.Type -notin @('Allow', 'Deny')) { continue }
        $spec = Get-MtAnssiAdDcSyncAceSpec -Ace $entry
        if ($null -eq $spec) { continue }
        if (-not $targetCache.ContainsKey($entry.Sid)) {
            $targetCache[$entry.Sid] = Resolve-MtAnssiAdDcSyncSidTarget -Sid $entry.Sid `
                -Privileged $Privileged -SecurityMemberMap $secMap -AllUsers $allUsers `
                -ServiceAccount $svc -RootEaSid $rootEaSid
        }
        $target = $targetCache[$entry.Sid]
        if ($entry.Type -eq 'Allow') {
            if ($target.UnresolvedSid) { $unresolvedSid.Add($target.UnresolvedSid) }
            foreach ($uDn in $target.UnresolvedDn) { $unresolvedDn.Add($uDn) }
        }
        if ($entry.Type -eq 'Allow' -and $entry.Conditional) {
            Add-MtAnssiAdDcSyncConditionalGap -Target $target -Sid $entry.Sid `
                -UnresolvedDn $unresolvedDn -UnresolvedSid $unresolvedSid
            continue
        }
        foreach ($u in $target.Users) {
            Merge-MtAnssiAdDcSyncUserState -Table $byDn -Entry $u `
                -AceType $entry.Type -Spec $spec -Source $target.Source
        }
    }

    $known = Get-MtAnssiAdKnownRootGroup -Result $Privileged -State $State `
        -Unresolved @($unresolvedDn)
    $filteredDn = @($unresolvedDn | Where-Object { $_ -notin $known.DistinguishedName })
    $privUnresolved = @($Privileged.Unresolved | ForEach-Object {
            if ($_.DistinguishedName) { [string]$_.DistinguishedName } else { [string]$_ }
        } | Where-Object { $_ -and -not $svc.Dn.Contains($_) })
    $allUnresolved = [string[]]@(@($unresolvedSid) + $filteredDn + $privUnresolved |
            Sort-Object -Unique)
    return [pscustomobject]@{
        Finding    = Select-MtAnssiAdDcSyncSpnFinding -Record @($byDn.Values)
        Unresolved = $allUnresolved
        GapNote    = Format-MtAnssiAdDcSyncGapNote -Unresolved $allUnresolved `
            -Privileged $Privileged -Gap $known.Gap
    }
}
