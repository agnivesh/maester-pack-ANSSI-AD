function Select-MtAnssiAdDcSyncAceRight {
    <#
    .SYNOPSIS
    Returns the DCSync-related right granted by an allow ACE on the domain root, if any.

    .DESCRIPTION
    Matches non-InheritOnly allow ACEs for GenericAll (0x10000000 or 0xF01FF on the object or
    domainDNS class), AllExtendedRights (0x100 with no object type), DS-Replication-Get-Changes
    (1131f6aa), DS-Replication-Get-Changes-All (1131f6ad), or
    DS-Replication-Get-Changes-In-Filtered-Set (89e95b76), unless cancelled by an earlier deny
    ACE (Get-MtAnssiAdCancellingDeny).

    .PARAMETER Ace
    The access control entry to evaluate.

    .PARAMETER Deny
    Earlier non-InheritOnly deny ACEs on the domain naming context root.

    .EXAMPLE
    Select-MtAnssiAdDcSyncAceRight -Ace $ace -Deny $deny.ToArray()

    Returns the matched right name, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowEmptyCollection()]
        [object[]] $Deny = @()
    )

    $domainGuid = '19195a5b-6da0-11d0-afd3-00c04fd930c9'
    $rules = @(
        @{ Name = 'GenericAll'; Mask = [uint32]0x10000000; Type = @('', $domainGuid) }
        @{ Name = 'GenericAll'; Mask = [uint32]0xF01FF; Type = @('', $domainGuid) }
        @{ Name = 'AllExtendedRights'; Mask = [uint32]0x100; Type = @('') }
        @{ Name = 'GetChanges'; Mask = [uint32]0x100
            Type = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2') }
        @{ Name = 'GetChangesAll'; Mask = [uint32]0x100
            Type = @('1131f6ad-9c07-11d1-f79f-00c04fc2dcd2') }
        @{ Name = 'GetChangesFiltered'; Mask = [uint32]0x100
            Type = @('89e95b76-444d-4c62-991a-0facbeda640c') }
    )
    foreach ($rule in $rules) {
        if (($Ace.Mask -band $rule.Mask) -ne $rule.Mask) { continue }
        if ($Ace.ObjectType -notin $rule.Type) { continue }
        if ($null -eq (Get-MtAnssiAdCancellingDeny -Ace $Ace -Deny $Deny -Bit $rule.Mask)) {
            return $rule.Name
        }
    }
    return $null
}

function Get-MtAnssiAdDcSyncTrustee {
    <#
    .SYNOPSIS
    Lists the trustees granted replication rights on the domain naming context root.

    .DESCRIPTION
    Walks the DACL of the domain naming context root in order, skipping InheritOnly entries and
    excluding S-1-5-9 (Enterprise Domain Controllers) and S-1-5-18 (Local System). Returns one
    object per trustee SID with Sid and Rights.

    .PARAMETER Ace
    The ACEs of the domain naming context root from Read-MtAnssiAdDomainObjectAce.

    .EXAMPLE
    Get-MtAnssiAdDcSyncTrustee -Ace $read.Ace

    Returns trustees with their effective replication rights on the domain root.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace = @()
    )

    $deny = [System.Collections.Generic.List[object]]::new()
    $bySid = [ordered]@{}
    $ignored = @('', 'S-1-5-9', 'S-1-5-18')
    foreach ($entry in $Ace) {
        if ($entry.InheritOnly) { continue }
        if ($entry.Type -eq 'Deny') { $deny.Add($entry); continue }
        if ($entry.Type -ne 'Allow' -or $entry.Sid -in $ignored) { continue }
        $right = Select-MtAnssiAdDcSyncAceRight -Ace $entry -Deny $deny.ToArray()
        if (-not $right) { continue }
        if (-not $bySid.Contains($entry.Sid)) {
            $bySid[$entry.Sid] = [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        $null = $bySid[$entry.Sid].Add($right)
    }
    foreach ($sid in $bySid.Keys) {
        [pscustomobject]@{ Sid = $sid; Rights = [string[]]@($bySid[$sid]) }
    }
}

function Add-MtAnssiAdDcSyncUserHit {
    <#
    .SYNOPSIS
    Records replication rights and source for a user account in the aggregation table.

    .DESCRIPTION
    Skips non-user entries (computers, DCs/RODCs, and groups are excluded by Kind -ne 'User').

    .PARAMETER Table
    Aggregation hashtable keyed by distinguished name.

    .PARAMETER Entry
    Directory index entry from Get-MtAnssiAdDirectoryIndex.

    .PARAMETER Rights
    Replication rights granted through this path.

    .PARAMETER Source
    Group name or 'Direct ACE'.

    .EXAMPLE
    Add-MtAnssiAdDcSyncUserHit -Table $byDn -Entry $entry -Rights $rights -Source 'Direct ACE'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string[]] $Rights,
        [Parameter(Mandatory)] [string] $Source
    )

    if ($Entry.Kind -ne 'User') { return }
    $dn = [string]$Entry.Item.DistinguishedName
    if (-not $Table.ContainsKey($dn)) {
        $Table[$dn] = [pscustomobject]@{
            Entry  = $Entry
            Rights = [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
            Source = [System.Collections.Generic.HashSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
    }
    foreach ($right in $Rights) { $null = $Table[$dn].Rights.Add($right) }
    $null = $Table[$dn].Source.Add($Source)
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
    Selects users holding GenericAll, AllExtendedRights, or both GetChanges and GetChangesAll
    who have at least one servicePrincipalName, sorted by SamAccountName.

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
        $hasAll = ('GenericAll' -in $rec.Rights) -or ('AllExtendedRights' -in $rec.Rights)
        $hasPair = ('GetChanges' -in $rec.Rights) -and ('GetChangesAll' -in $rec.Rights)
        $spns = @($rec.Entry.Item.ServicePrincipalName | Where-Object { $_ })
        if (-not ($hasAll -or $hasPair) -or $spns.Count -eq 0) { continue }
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

function Add-MtAnssiAdDcSyncGroupHit {
    <#
    .SYNOPSIS
    Walks a DCSync trustee group and records user hits and unresolved member DNs.

    .DESCRIPTION
    Uses Get-MtAnssiAdGroupReach to expand direct, nested, and primaryGroupID members, records
    user hits in Table, and appends non-service-account unresolved DNs to UnresolvedDn.

    .PARAMETER GroupEntry
    The group entry from Privileged.Index.

    .PARAMETER Rights
    Replication rights granted to the group.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Table
    Aggregation hashtable keyed by distinguished name.

    .PARAMETER ServiceDn
    Distinguished names of managed service accounts to exclude.

    .PARAMETER UnresolvedDn
    List collecting unresolved member distinguished names.

    .EXAMPLE
    Add-MtAnssiAdDcSyncGroupHit -GroupEntry $entry -Rights $item.Rights -Privileged $p `
        -Table $byDn -ServiceDn $svc.Dn -UnresolvedDn $unresolvedDn
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $GroupEntry,
        [Parameter(Mandatory)] [string[]] $Rights,
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ServiceDn,
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]] $UnresolvedDn
    )

    $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$GroupEntry.Item.DistinguishedName) `
        -MemberMap $Privileged.MemberMap -Index $Privileged.Index
    foreach ($u in $reach.Unresolved) {
        if (-not $ServiceDn.Contains($u)) { $UnresolvedDn.Add($u) }
    }
    $groupName = [string]$GroupEntry.Item.Name
    foreach ($hit in $reach.Account) {
        Add-MtAnssiAdDcSyncUserHit -Table $Table -Entry $hit.Entry `
            -Rights $Rights -Source $groupName
    }
}

function Get-MtAnssiAdDcSyncSpnAccount {
    <#
    .SYNOPSIS
    Finds user accounts with effective DCSync permissions and a service principal name.

    .DESCRIPTION
    Resolves each domain root replication trustee via the directory index, broad built-in SIDs,
    and group reach (direct members, nested groups, and primaryGroupID). Aggregates effective
    rights per User account and flags those holding GenericAll, AllExtendedRights, or both
    GetChanges and GetChangesAll that have at least one servicePrincipalName. Excludes MSAs/gMSAs
    and child-domain forest-root Enterprise Admins, and tracks remaining unresolved trustees,
    group members, and privileged-list gaps for fail-closed handling.

    .PARAMETER Trustee
    Trustees returned by Get-MtAnssiAdDcSyncTrustee.

    .PARAMETER Privileged
    Result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    State returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdDcSyncSpnAccount -Trustee $trustees -Privileged $privileged -State $adState

    Returns Finding, Unresolved, and GapNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Trustee = @(),
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State
    )

    $byDn = @{}
    $unresolvedSid = [System.Collections.Generic.List[string]]::new()
    $unresolvedDn = [System.Collections.Generic.List[string]]::new()
    $relevant = @('GenericAll', 'AllExtendedRights', 'GetChanges', 'GetChangesAll')
    $svc = Get-MtAnssiAdDcSyncServiceAccountSet -ServiceAccount $State.ServiceAccounts
    $rootEaSid = Get-MtAnssiAdDcSyncRootEaSid -State $State
    $broadSids = @{
        'S-1-5-11'                     = 'Authenticated Users'
        'S-1-1-0'                      = 'Everyone'
        'S-1-5-32-545'                 = 'Users'
        "$($Privileged.DomainSid)-513" = 'Domain Users'
    }
    $allUsers = @($Privileged.Index.ByDn.Values | Where-Object { $_.Kind -eq 'User' })

    foreach ($item in $Trustee) {
        if (@($item.Rights | Where-Object { $_ -in $relevant }).Count -eq 0) { continue }
        if ($broadSids.ContainsKey($item.Sid)) {
            foreach ($u in $allUsers) {
                Add-MtAnssiAdDcSyncUserHit -Table $byDn -Entry $u `
                    -Rights $item.Rights -Source $broadSids[$item.Sid]
            }
            continue
        }
        $entry = $Privileged.Index.BySid[$item.Sid]
        if ($null -eq $entry) {
            if (-not $svc.Sid.Contains($item.Sid) -and $item.Sid -ne $rootEaSid) {
                $unresolvedSid.Add($item.Sid)
            }
            continue
        }
        if ($entry.Kind -eq 'Group') {
            Add-MtAnssiAdDcSyncGroupHit -GroupEntry $entry -Rights $item.Rights `
                -Privileged $Privileged -Table $byDn -ServiceDn $svc.Dn `
                -UnresolvedDn $unresolvedDn
        } else {
            Add-MtAnssiAdDcSyncUserHit -Table $byDn -Entry $entry `
                -Rights $item.Rights -Source 'Direct ACE'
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
