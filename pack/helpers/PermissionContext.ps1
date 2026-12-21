function Add-MtAnssiAdRevealedValue {
    <#
    .SYNOPSIS
    Files the accounts of msDS-RevealedList values under the RODC that cached them.

    .DESCRIPTION
    Each value is a DN-with-string (S:<length>:<secret attribute>:<distinguished name>, MS-ADTS
    3.1.1.2.2.2.1). Adds the RODC name to the set of the account's distinguished name in Table.
    Returns whether the RODC could be assessed: it has at least one value, and every value has
    that form. The values are read in a plain loop: an RODC can hold many.

    .PARAMETER Table
    A hashtable (keys ignore case) from the distinguished name of an account to a set of RODC names.

    .PARAMETER Value
    The values of msDS-RevealedList of one RODC.

    .PARAMETER Rodc
    The name of that RODC.

    .EXAMPLE
    Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values -Rodc 'RO1'

    Changes the table; returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Value,
        [Parameter(Mandatory)] [string] $Rodc
    )

    $found = $false
    $valid = $true
    foreach ($item in $Value) {
        if ([string]$item -notmatch '^S:\d+:[^:]*:(?<dn>.+)$') {
            $valid = $false
            continue
        }
        $found = $true
        $dn = $Matches['dn']
        if (-not $Table.ContainsKey($dn)) {
            $Table[$dn] = [System.Collections.Generic.SortedSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        $null = $Table[$dn].Add($Rodc)
    }
    return $found -and $valid
}

function Add-MtAnssiAdRootTrustee {
    <#
    .SYNOPSIS
    Trusts the principals of a child domain that an administrator group of the forest root holds.

    .DESCRIPTION
    Such an account is privileged, but no group of its own domain shows it, so the trusted set
    lacks it and its rights would be reported. Asks once for each SID of a collected account or
    group (Test-MtAnssiAdRootAdminMember) and adds those found to TrustedSid of the context. Does
    nothing in the forest root domain, or when the SID of the root is not known.

    Only a positive answer changes anything. When a search fails, the rights stay findings,
    RootLookupNote of the context says so, and no other search is made.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext. Its TrustedSid, RootAsked, RootParent and
    RootLookupNote are changed.

    .PARAMETER Sid
    The SIDs of the principals with a right that are not trusted.

    .EXAMPLE
    Add-MtAnssiAdRootTrustee -Context $context -Sid $rows.Sid

    Completes $context.TrustedSid.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()] [string[]] $Sid
    )

    if ([string]$Context.ForestRootSid -in '', $Context.DomainSid) { return }
    if ($Context.RootLookupNote) { return }
    $entry = @($Sid | Where-Object { $_ -and $Context.RootAsked.Add($_) } |
            ForEach-Object { $Context.Privileged.Index.BySid[$_] } |
            Where-Object { $_ -and -not (Test-MtAnssiAdBroadSid -Sid $_.Sid) })
    try {
        # One search for all of them; the test below then reads only the groups above.
        Read-MtAnssiAdRootParent -Context $Context `
            -DistinguishedName @($entry | ForEach-Object { [string]$_.Item.DistinguishedName })
        foreach ($item in $entry) {
            if (Test-MtAnssiAdRootAdminMember -Context $Context -Entry $item) {
                $null = $Context.TrustedSid.Add($item.Sid)
            }
        }
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $Context.RootLookupNote = 'The groups of accounts of this domain with a right could not ' +
        "be read ($(Get-MtSafeMarkdown $message)): a reported account may be an administrator " +
        'through a group of the forest root domain.'
    }
}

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

function Get-MtAnssiAdDenyScope {
    <#
    .SYNOPSIS
    Returns the trustees whose deny entries also hold for another trustee.

    .DESCRIPTION
    A deny entry holds for a trustee when it names that trustee, or a group that holds everyone
    the trustee stands for. Two such groups are considered:

    - Everyone (S-1-1-0), except for a trustee that can hold Anonymous Logon, which is not in
      Everyone by default: Anonymous Logon itself (S-1-5-7), Network (S-1-5-2) and Pre-Windows
      2000 Compatible Access (S-1-5-32-554);
    - Authenticated Users (S-1-5-11), except for those, for Everyone, and for the guests, which
      are not authenticated users: Guests (S-1-5-32-546), the Guest account (RID 501) and Domain
      Guests (RID 514).

    .PARAMETER Sid
    The trustee of the allow entry.

    .EXAMPLE
    Get-MtAnssiAdDenyScope -Sid 'S-1-5-21-1-2-3-1105'

    Returns that SID, S-1-1-0 and S-1-5-11.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string] $Sid
    )

    $scope = [System.Collections.Generic.List[string]]::new()
    $scope.Add($Sid)
    $mayHoldAnonymous = $Sid -in @('S-1-5-7', 'S-1-5-2', 'S-1-5-32-554')
    $mayHoldGuest = $Sid -in @('S-1-1-0', 'S-1-5-32-546') -or
    $Sid -match '^S-1-5-21-\d+-\d+-\d+-(501|514)$'
    if (-not $mayHoldAnonymous) { $scope.Add('S-1-1-0') }
    if (-not $mayHoldAnonymous -and -not $mayHoldGuest) { $scope.Add('S-1-5-11') }
    return $scope.ToArray()
}

function Get-MtAnssiAdCancellingDeny {
    <#
    .SYNOPSIS
    Returns the first earlier deny entry that takes a right away from an allow entry.

    .DESCRIPTION
    A deny entry cancels the right when it holds for the trustee of the allow entry
    (Get-MtAnssiAdDenyScope), when its mask covers every bit of the right, and when its object
    type is empty or the same as the allow entry's. For a property write (0x20), the object type
    may also be one that stands above the attribute (MS-ADTS 5.1.3.3.3): the class of the object,
    which stands for all its properties, or the property set of the attribute
    (Get-MtAnssiAdAttributeSet). The opposite does not hold: a deny on one attribute leaves the
    rest of a set. When the allow entry is on a property set instead, a deny on the attribute the
    rule checks (AttributeGuid, given by the caller) does cancel it for that rule: that deny
    leaves the rest of the set writable, but not that attribute. Returns that deny entry, or
    nothing.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries that come before it in the DACL and apply to the object.

    .PARAMETER Bit
    The access mask bits of the right.

    .PARAMETER ClassGuid
    The schemaIDGUID of the class of the object, empty when it is not known.

    .PARAMETER AttributeGuid
    The attribute the matched rule checks, when the allow entry is on its property set. Empty
    otherwise.

    .EXAMPLE
    Get-MtAnssiAdCancellingDeny -Ace $ace -Deny $deny -Bit 0x40000

    Returns a deny of WRITE_DAC for Everyone placed before the allow entry, if there is one.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowEmptyCollection()]
        [object[]] $Deny = @(),

        [Parameter(Mandatory)]
        [uint32] $Bit,

        [string] $ClassGuid = '',

        [AllowEmptyString()]
        [string] $AttributeGuid = ''
    )

    $denySid = Get-MtAnssiAdDenyScope -Sid $Ace.Sid
    $type = @('', $Ace.ObjectType)
    if ($Bit -eq 0x20) {
        $above = @($ClassGuid, (Get-MtAnssiAdAttributeSet -AttributeGuid $Ace.ObjectType))
        $type += @($above | Where-Object { $_ })
        if ($AttributeGuid) { $type += $AttributeGuid }
    }
    foreach ($entry in $Deny) {
        if ($entry.Sid -in $denySid -and $entry.ObjectType -in $type -and
            ($entry.Mask -band $Bit) -eq $Bit) {
            return $entry
        }
    }
}

function Get-MtAnssiAdExpectedOwnerPattern {
    <#
    .SYNOPSIS
    Returns the regular expression of the owners that ANSSI expects.

    .DESCRIPTION
    ANSSI expects Domain Admins (the domain SID followed by 512), Enterprise Admins (the SID of
    the forest root domain followed by 519), Administrators (S-1-5-32-544) or SYSTEM (S-1-5-18).
    When the SID of the forest root domain is not known, RID 519 of any domain matches: the
    caller counts such an owner as not assessed (Get-MtAnssiAdUnreadOwner).

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    $ownerSid -match (Get-MtAnssiAdExpectedOwnerPattern -DomainSid $sid -ForestRootSid $rootSid)

    Tells whether the owner is one of the four.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $rootSid = 'S-1-5-21-\d+-\d+-\d+'
    if ($ForestRootSid) { $rootSid = [regex]::Escape($ForestRootSid) }
    return "^($([regex]::Escape($DomainSid))-512|$rootSid-519|S-1-5-32-544|S-1-5-18)$"
}

function Get-MtAnssiAdOwnerFinding {
    <#
    .SYNOPSIS
    Groups the objects older than 7 days whose owner ANSSI does not expect, by owner.

    .DESCRIPTION
    ANSSI expects users, computers, managed service accounts, groups, organizational units and
    GPOs to be owned by Domain Admins (the domain SID followed by 512), Enterprise Admins (the
    SID of the forest root domain followed by 519), Administrators (S-1-5-32-544) or SYSTEM
    (S-1-5-18). Objects created in the last 7 days are left out; an object without a creation
    date is checked. An object whose owner was not read is left out, and so is one whose owner
    has RID 519 when the SID of the forest root domain is not known, or whose class is hidden
    (ClassHidden): the caller counts them as not assessed (Get-MtAnssiAdUnreadOwner).

    Returns one object per unexpected owner with OwnerSid, OwnerName (the name of the owner when
    it is one of the objects given, otherwise empty), ObjectCount and Example (up to 3 object
    names), the owners with the most objects first, then by SID.

    .PARAMETER Object
    The objects, as Search-MtAnssiAdObjectOwner returns them.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .PARAMETER Now
    The current date, from which the 7 days are counted.

    .EXAMPLE
    Get-MtAnssiAdOwnerFinding -Object $objects -DomainSid $sid -ForestRootSid $rootSid -Now $now

    Returns the unexpected owners.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $cutoff = $Now.AddDays(-7)
    $expected = Get-MtAnssiAdExpectedOwnerPattern -DomainSid $DomainSid `
        -ForestRootSid $ForestRootSid
    $nameBySid = @{}
    $Object.Where({ $_.Sid }).ForEach({ $nameBySid[[string]$_.Sid] = $_.Name })
    $byOwner = @{}
    foreach ($item in $Object.Where({ -not $_.ClassHidden })) {
        $owner = [string]$item.OwnerSid
        if (-not $owner -or $item.Created -gt $cutoff -or $owner -match $expected) { continue }
        if (-not $byOwner.ContainsKey($owner)) {
            $byOwner[$owner] = [PSCustomObject]@{
                OwnerSid    = $owner
                OwnerName   = [string]$nameBySid[$owner]
                ObjectCount = 0
                Example     = [System.Collections.Generic.List[string]]::new()
            }
        }
        $finding = $byOwner[$owner]
        $finding.ObjectCount++
        if ($finding.Example.Count -lt 3) { $finding.Example.Add([string]$item.Name) }
    }

    $mostFirst = @{ Expression = 'ObjectCount'; Descending = $true }
    return @($byOwner.Values | Sort-Object -Property $mostFirst, OwnerSid)
}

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

function Get-MtAnssiAdRevealRule {
    <#
    .SYNOPSIS
    Returns the rights to choose which secrets a read-only domain controller may store.

    .DESCRIPTION
    An attacker who controls a read-only domain controller gets the secrets it may store. Writing
    msDS-RevealOnDemandGroup (303d9f4a) adds accounts to these, and writing msDS-NeverRevealGroup
    (15585999) removes the exceptions. The right needs control of the server to be of use, so it
    has level 2, potentially dangerous. Get-MtAnssiAdRodcControl keeps it on read-only domain
    controllers only: other servers do not use the attributes.

    .EXAMPLE
    Get-MtAnssiAdRevealRule

    Returns two rows in the form of Get-MtAnssiAdAceRule.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($type in '303d9f4a-1dd6-4b38-8fc5-33afe8c988ad',
        '15585999-fd49-4d66-b25d-eeb96aba8174') {
        [PSCustomObject]@{
            Control = 'WriteRevealGroup'; Level = 2; Mask = [uint32]0x20; ObjectType = $type
            Class = $null; IgnoreType = $null
        }
    }
}

function Get-MtAnssiAdTrusteeDoubt {
    <#
    .SYNOPSIS
    Says why a principal outside the trusted set may be privileged after all, if it may.

    .DESCRIPTION
    Returns an empty string when it is certain that the principal is not privileged. What was
    not read about one object never casts doubt on another that it cannot concern, so the owner
    of an ordinary object cannot turn findings about others into doubts:

    - Every principal is in doubt when the members of a privileged group are not known at all.
    - A collected account is in doubt when its own primary group was not read, when it is in a
      group that may be Key Admins, or when a privileged group hides members and its own memberOf
      does not show otherwise (Get-MtAnssiAdMembershipDoubt).
    - A SID of the domain that was not collected may be a member that could not be identified, one
      whose SID was not read, or a member that a group hides.
    - A SID of another domain may be a member there, or an administrator of a forest root domain
      whose SID is not known.
    - Any other SID is a well-known one, and may only be a member under that SID or hidden.

    Accounts that stand for everybody (Test-MtAnssiAdBroadSid) are never in doubt. An account of
    a child domain in a group of the forest root is trusted when its memberOf shows it
    (Add-MtAnssiAdRootTrustee); when nothing shows it, it is not recognised.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Sid
    The SID of the principal.

    .EXAMPLE
    Get-MtAnssiAdTrusteeDoubt -Context $context -Sid 'S-1-5-21-1-2-3-1105'

    Returns '' or the reason, which is not escaped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    if (Test-MtAnssiAdBroadSid -Sid $Sid) { return '' }
    $index, $gap = $Context.Privileged.Index, $Context.TrustGap
    $entry = $index.BySid[$Sid]
    if ($entry -and $index.UnknownPrimaryGroup.Contains($entry)) {
        return 'Its primary group was not read.'
    }
    $open = 'It may be a member of a group whose members were not read: '
    if ($gap.Open.Count -gt 0) { return $open + (Join-MtAnssiAdName -Name $gap.Open) }
    if ($entry) {
        if (-not $gap.System.ContainsKey($Sid)) {
            return Get-MtAnssiAdMembershipDoubt -Context $Context -Entry $entry
        }
        return 'It is in this group made by Windows, whose SID was not read and which may be ' +
        "Key Admins or Enterprise Key Admins: $($gap.System[$Sid])."
    }

    return Get-MtAnssiAdUncollectedDoubt -Context $Context -Sid $Sid
}

function Get-MtAnssiAdRightDoubt {
    <#
    .SYNOPSIS
    Says why a right may be legitimate, or returns an empty string for a certain finding.

    .DESCRIPTION
    A row on which the caller set Certain is a finding, and so is the right of a principal that
    stands for ordinary accounts (Test-MtAnssiAdBroadSid). A row on which the caller set
    Uncertain is in doubt, for the reason in Why. For any other row the trustee decides
    (Get-MtAnssiAdTrusteeDoubt); the answer is kept in DoubtBySid of the context.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    A row of Get-MtAnssiAdAceControl, which a caller may mark with Certain, Uncertain and Why.

    .EXAMPLE
    $rows | Where-Object { -not (Get-MtAnssiAdRightDoubt -Context $context -Row $_) }

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Row
    )

    $sid = [string]$Row.Sid
    if ($Row.Certain -or (Test-MtAnssiAdBroadSid -Sid $sid)) { return '' }
    if ($Row.Uncertain) {
        $default = 'It was not collected, so it may be privileged.'
        return @($Row.Why, $default).Where({ $_ }, 'First')[0]
    }
    if (-not $Context.DoubtBySid.ContainsKey($sid)) {
        $Context.DoubtBySid[$sid] = Get-MtAnssiAdTrusteeDoubt -Context $Context -Sid $sid
    }
    return $Context.DoubtBySid[$sid]
}

function Get-MtAnssiAdSuppliedSubjectAssessment {
    <#
    .SYNOPSIS
    Reads the PKI objects of the forest and works out the findings of ANSSI-AD-003.

    .DESCRIPTION
    Reads, from CN=Public Key Services in the Configuration partition, the certificate templates
    (with their permissions and the attributes that tell whether the requester names the
    certificate, what it can be used for and whether it needs an approval), the enrollment
    services that publish them, and the certificates of the CAs and of the NTAuthCertificates
    store. Selects the templates that let the requester name a certificate used to log on
    (Get-MtAnssiAdAuthenticationTemplate) and lists who outside the trusted set can enroll.

    Returns the templates that were judged (Judged; one can be in Unread too when only a part of
    its permissions could be judged), the findings (Finding) and the templates that could not be
    judged (Unread), for the caller to count as not assessed: those whose name flags were not
    returned, those whose owner, permissions or class could not be read, and the published names
    that match no template read (Get-MtAnssiAdMissingTemplate). One search returns every object
    and the classes are picked after it, since a filter on the class misses an object that hides
    it (Select-MtAnssiAdObjectOfClass). Throws when the RootDSE does not name the Configuration
    partition or a search fails. CertificateFailure is the error when the certificates of the CAs
    could not be read: no CA is then known to be trusted for logon, which only affects the remark
    about it.

    .PARAMETER AdState
    The collected state, with RootDSE and ProtocolEvidence.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid).

    .EXAMPLE
    Get-MtAnssiAdSuppliedSubjectAssessment -AdState $adState -TrustedSid $trusted

    Returns the templates judged and the enrollment rights of untrusted principals on them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $AdState,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    $evidence = $AdState.ProtocolEvidence
    $configuration = (Get-MtAnssiAdNamingContextHead -RootDse $AdState.RootDSE).Configuration
    $attribute = @('msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage',
        'msPKI-Certificate-Application-Policy', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature',
        'certificateTemplates')
    $pks = "CN=Public Key Services,CN=Services,$configuration"
    $all = @(Search-MtAnssiAdObjectSecurity -Evidence $evidence -Scope Subtree -SearchBase $pks `
            -Attribute $attribute)
    $templates = @(Select-MtAnssiAdObjectOfClass -Object $all -Class 'pKICertificateTemplate' `
            -Below "CN=Certificate Templates,$pks")
    $enrollment = @(Select-MtAnssiAdObjectOfClass -Object $all -Class 'pKIEnrollmentService' `
            -Below "CN=Enrollment Services,$pks")
    $certificates = Read-MtAnssiAdCaCertificate -Evidence $evidence `
        -ConfigurationNamingContext $configuration
    $publication = Get-MtAnssiAdTemplatePublication -EnrollmentService $enrollment `
        -CaCertificate $certificates.Object -ConfigurationNamingContext $configuration

    $selected = @(Get-MtAnssiAdAuthenticationTemplate -Template $templates)
    $byDn = @{}
    foreach ($item in $templates) { $byDn[$item.DistinguishedName] = $item }
    foreach ($item in $selected) {
        $problem = $byDn[$item.DistinguishedName].Problem
        if (-not $problem -and $item.Unread) { $problem = 'The name flags were not returned.' }
        $item | Add-Member -NotePropertyName Problem -NotePropertyValue $problem
    }
    $unread = @($selected | Where-Object { $_.Problem })
    $judged = @($selected | Where-Object {
            -not $_.Unread -and $null -ne $byDn[$_.DistinguishedName].Ace
        })
    $objects = @($judged | ForEach-Object { $byDn[$_.DistinguishedName] })
    $rights = @(Get-MtAnssiAdEnrollmentRight -Object $objects -TrustedSid $TrustedSid)
    return [PSCustomObject]@{
        Judged  = $judged
        Finding = @(Get-MtAnssiAdEnrollmentFinding -Right $rights -Template $judged `
                -Publication $publication)
        Unread  = $unread + @(Get-MtAnssiAdMissingTemplate -EnrollmentService $enrollment `
                -Template $templates)
        CertificateFailure = $certificates.Failure
    }
}

function Get-MtAnssiAdTrusteeName {
    <#
    .SYNOPSIS
    Builds the names under which a result shows the trustees of rights.

    .DESCRIPTION
    Returns a hashtable from SID to name: the account name (or the name) of each collected user,
    computer and group, and the usual names of Everyone, Authenticated Users and Anonymous
    Logon. A SID that is not in it, for example of a deleted account or of another domain, is
    shown as it is. The names come from the directory: escape them outside a table.

    .PARAMETER Principal
    The collected users, computers and groups.

    .EXAMPLE
    $name = Get-MtAnssiAdTrusteeName -Principal $context.Principal

    Returns 'Everyone' in $name['S-1-1-0'].
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = @{
        'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-7' = 'Anonymous Logon'
    }
    foreach ($item in $Principal) {
        $label = [string]$item.SamAccountName
        if (-not $label) { $label = [string]$item.Name }
        # Read directly: a call for each of hundreds of thousands of principals takes seconds.
        $sid = [string]$item.Sid.Value
        if (-not $sid) { $sid = ConvertFrom-MtAnssiAdSidValue -Value $item.Sid }
        if ($sid -and $label) { $name[$sid] = $label }
    }
    return $name
}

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

function Get-MtAnssiAdUntrustedRight {
    <#
    .SYNOPSIS
    Lists the dangerous rights of untrusted principals on the objects that could be judged.

    .DESCRIPTION
    Runs Get-MtAnssiAdAceControl with the trusted set of the context on every object whose
    entries were read, those that are only partly assessed included. In a child domain, a
    principal that is privileged through a group of the forest root is trusted too
    (Select-MtAnssiAdRowOutsideRoot). The others are left to
    Write-MtAnssiAdPermissionVerdict, which counts them. With Level, every row gets that ANSSI
    level: some checkpoints have only one.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Object
    The objects, as Read-MtAnssiAdPermission returns them.

    .PARAMETER Rule
    The rights to look for; those of Get-MtAnssiAdAceRule without it.

    .PARAMETER Level
    The one ANSSI level of the check, or 0.

    .EXAMPLE
    Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object

    Returns the rows to give to Write-MtAnssiAdPermissionVerdict.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowEmptyCollection()]
        [object[]] $Rule = @(),

        [ValidateRange(0, 4)]
        [int] $Level = 0
    )

    $judged = @($Object | Where-Object { $null -ne $_.Ace })
    $rows = @(Get-MtAnssiAdAceControl -Object $judged -TrustedSid $Context.TrustedSid -Rule $Rule)
    foreach ($row in Select-MtAnssiAdRowOutsideRoot -Context $Context -Row $rows) {
        if ($Level -gt 0) { $row.Level = $Level }
        $row
    }
}

function Search-MtAnssiAdObjectOwner {
    <#
    .SYNOPSIS
    Reads the owner of the users, groups, organizational units and GPOs of the domain.

    .DESCRIPTION
    Runs one paged search with Search-MtAnssiAdLdap under the domain naming context, with the SD
    flags control set to the owner alone (1), and keeps the users (computers and managed service
    accounts included), groups, organizational units and GPOs. The filter is (objectClass=*),
    which is true for every object (MS-ADTS 3.1.1.3.1.3.1): a filter on the class misses an
    object that hides its objectClass from the identity that reads (3.1.1.4.3). Such an object is
    returned with ClassHidden set when it may be one of these (Test-MtAnssiAdHiddenClassRelevant).

    Returns Object, LeftOutCount, the number of objects that hide their class and were left out,
    and HealthMailboxCount, the number of Exchange health mailboxes left out as ANSSI does
    (Select-MtAnssiAdOwnedRow). Each object comes through ConvertFrom-MtAnssiAdSecurityRow
    -OwnerOnly, with ClassHidden and two more values: Sid (objectSid, so an owner can be named
    from the objects read) and Created (whenCreated in UTC, $null when it was not read). An object
    whose owner was not read has a Problem. Throws when the search fails.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Search-MtAnssiAdObjectOwner -Evidence $adState.ProtocolEvidence

    Returns in Object one entry per user, computer, group, organizational unit and GPO.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -Filter '(objectClass=*)' `
        -Attribute 'name', 'objectClass', 'whenCreated' `
        -BinaryAttribute 'nTSecurityDescriptor', 'objectSid' -SecurityDescriptorFlags 1
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $wanted = Select-MtAnssiAdOwnedRow -Row @($rows) -DomainDn $Evidence.DefaultNamingContext
    $objects = foreach ($row in $wanted.Row) {
        $object = ConvertFrom-MtAnssiAdSecurityRow -Row $row -OwnerOnly
        $created = $null
        $text = [string]@($row.Attribute['whenCreated'])[0]
        $parsed = [datetime]::MinValue
        if ($text -match '^(\d{14})' -and
            [datetime]::TryParseExact($Matches[1], 'yyyyMMddHHmmss', $invariant, $styles,
                [ref]$parsed)) { $created = $parsed }
        $sid = ConvertFrom-MtAnssiAdSidByte -Byte @($row.Attribute['objectSid'])[0]
        $object | Add-Member -NotePropertyName Sid -NotePropertyValue $sid
        $object | Add-Member -NotePropertyName Created -NotePropertyValue $created
        $object | Add-Member -NotePropertyName ClassHidden -NotePropertyValue (
            $object.ObjectClass.Count -eq 0)
        $object
    }
    return [pscustomobject]@{
        Object = @($objects); LeftOutCount = $wanted.LeftOutCount
        HealthMailboxCount = $wanted.HealthMailboxCount
    }
}

function Read-MtAnssiAdObjectOwner {
    <#
    .SYNOPSIS
    Reads the owners of the objects of the domain with the pack's own search, or says why not.

    .DESCRIPTION
    Wraps Search-MtAnssiAdObjectOwner for the check of object owners. Returns Object (every
    object read, or $null), DomainSid, ForestRootSid, Unread (the objects whose owner cannot be
    judged: Get-MtAnssiAdUnreadOwner), Note and Reason.

    Note is a markdown-safe sentence for the result: how and as whom the owners were read
    (Format-MtAnssiAdReadNote), after the number of objects not assessed and the number left out
    (Format-MtAnssiAdLeftOutNote) when there are any.
    Reason is a markdown-safe sentence to skip the test with when Object is $null:

    - Maester returned no domain or no details of its connection, or the domain SID was not read;
    - the read failed: the error, on one line (Format-MtAnssiAdReadFailure);
    - no object was found whose class was read: every domain holds users and groups, so the
      identity may lack read access.

    A reason that follows a read names the identity and ends with the note about a credential
    Maester was given, if any.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with the Domain and Trusts categories.

    .PARAMETER Now
    The current date in UTC, from which the 7 days are counted.

    .EXAMPLE
    $read = Read-MtAnssiAdObjectOwner -State $adState -Now $now

    Returns the objects in $read.Object, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $result = [pscustomobject]@{
        Object = $null; DomainSid = $null; ForestRootSid = $null; Unread = @(); Note = $null
        Reason = $null
    }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'ProtocolEvidence'
    if ($result.Reason) { return $result }
    $result.DomainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    if (-not $result.DomainSid) {
        $result.Reason = 'The SID of the domain was not read: the expected owners are found by it.'
        return $result
    }

    $context = Get-MtAnssiAdReadContext -State $State
    $subject = 'The users, computers, groups, organizational units and GPOs'
    try {
        $search = Search-MtAnssiAdObjectOwner -Evidence $State.ProtocolEvidence
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    $objects = @($search.Object)
    $leftOut = Format-MtAnssiAdLeftOutNote -Count $search.LeftOutCount `
        -HealthMailboxCount $search.HealthMailboxCount
    $known = @($objects | Where-Object { -not $_.ClassHidden })
    if ($known.Count -eq 0) {
        $result.Reason = "The pack, reading as $($context.SafeIdentity), found no user, group, " +
        'organizational unit or GPO. Every domain holds them: the identity may lack read access.' +
        " $leftOut".TrimEnd() + $context.CredentialNote
        return $result
    }

    $result.Object = $objects
    $owner = Get-MtAnssiAdUnreadOwner -State $State -Object $objects -Now $Now
    $result.ForestRootSid = $owner.ForestRootSid
    $result.Unread = $owner.Unread
    $readNote = Format-MtAnssiAdReadNote -Subject "$subject ($($known.Count))" -Context $context
    $result.Note = $owner.Note + $leftOut + $readNote
    return $result
}

function Read-MtAnssiAdPermission {
    <#
    .SYNOPSIS
    Reads the owner and DACL of objects for a check of permissions, or says why not.

    .DESCRIPTION
    Reads the objects named (Get-MtAnssiAdObjectSecurity), or every object of a search
    (Search-MtAnssiAdObjectSecurity) with the filter (objectClass=*), so that an object that
    hides its class is returned too (MS-ADTS 3.1.1.3.1.3.1). Returns Object, Reason, Note
    and Gap. After a search, Gap is a sentence when objects can hide from it
    (Get-MtAnssiAdListObjectGap): the check must give it to its verdict.

    An object that is not found, and the base of a search that is missing or hidden, is
    returned with a Problem and without Ace: the check counts it as not assessed. Reason is the
    sentence to skip with when the read failed otherwise; it names the identity. Note says how
    and as whom the objects were read.

    .PARAMETER State
    The state returned by Get-MtADDomainState, for a search with the Configuration category.

    .PARAMETER Subject
    What is read, as the start of a sentence, such as 'The permissions of the schema objects'.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER SearchBase
    The base of the search, instead of DistinguishedName.

    .PARAMETER Scope
    The scope of the search: OneLevel or Subtree (the default).

    .PARAMETER Attribute
    Extra attributes to read as text.

    .EXAMPLE
    Read-MtAnssiAdPermission -State $adState -Subject 'The permissions' -DistinguishedName $dn

    Returns the objects in Object, or the reason to skip in Reason.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Name')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory, ParameterSetName = 'Search')]
        [string] $SearchBase,

        [Parameter(ParameterSetName = 'Search')]
        [ValidateSet('OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree',

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $context = Get-MtAnssiAdReadContext -State $State
    $result = [pscustomobject]@{
        Object = @(); Reason = $null; Gap = ''
        Note   = Format-MtAnssiAdReadNote -Subject $Subject -Context $context
    }
    if ($PSCmdlet.ParameterSetName -eq 'Search') {
        $listObject = Get-MtAnssiAdListObjectGap -State $State
        $result.Gap = $listObject.Gap
        $result.Note = "$($result.Note) $($listObject.Note)".Trim()
    }
    try {
        if ($PSCmdlet.ParameterSetName -eq 'Name') {
            $result.Object = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $DistinguishedName `
                    -Attribute $Attribute -ProtocolEvidence $State.ProtocolEvidence)
        } else {
            $result.Object = @(Search-MtAnssiAdObjectSecurity -SearchBase $SearchBase `
                    -Scope $Scope -Attribute $Attribute -Evidence $State.ProtocolEvidence)
        }
    } catch {
        if (Test-MtAnssiAdNoSuchObject -ErrorRecord $_) {
            # The base of the search stands for what could not be searched.
            $result.Object = @([pscustomobject]@{
                    DistinguishedName = $SearchBase; Name = $SearchBase; ObjectClass = @()
                    OwnerSid = $null; Ace = $null; Attribute = $null
                    Problem = 'Not found by the identity that read.'
                })
            return $result
        }
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $Subject -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
    }
    return $result
}

function Read-MtAnssiAdSuppliedSubject {
    <#
    .SYNOPSIS
    Assesses the templates whose requester names a logon certificate, or says why not.

    .DESCRIPTION
    Wraps Get-MtAnssiAdSuppliedSubjectAssessment. Returns Object (each template judged, and each
    that could not be, with its Problem), Finding, JudgedCount, Gap, Reason and Note. A template
    that was judged only in part is in Object once, with its Problem. In a child domain, a right
    of an administrator of the root is left out (Select-MtAnssiAdRowOutsideRoot). Gap is a
    sentence when List Object mode can hide a template (Get-MtAnssiAdListObjectGap).

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Read-MtAnssiAdSuppliedSubject -State $adState -Context $context

    Returns the enrollment rights to report in Finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [object] $Context
    )

    $reader = Get-MtAnssiAdReadContext -State $State
    $subject = 'The certificate templates and their permissions'
    $result = [pscustomobject]@{
        Object = @(); Finding = @(); JudgedCount = 0; Gap = ''; Reason = $null; Note = ''
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $result.Gap = $listObject.Gap
    $note = Format-MtAnssiAdReadNote -Subject $subject -Context $reader
    $result.Note = "$note $($listObject.Note)".Trim()
    try {
        $read = Get-MtAnssiAdSuppliedSubjectAssessment -AdState $State `
            -TrustedSid $Context.TrustedSid
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject $subject -ErrorRecord $_ `
                -SafeIdentity $reader.SafeIdentity) + $reader.CredentialNote
        return $result
    }

    $result.Object = @($read.Judged | Where-Object { -not $_.Problem }) +
    @(foreach ($item in $read.Unread) {
            $name = if ($item.DistinguishedName) { $item.DistinguishedName } else { $item.Name }
            [pscustomobject]@{ DistinguishedName = $name; Problem = $item.Problem }
        })
    if ($read.CertificateFailure) {
        $failure = Format-MtAnssiAdReadFailure -Subject 'The certificates of the CAs' `
            -ErrorRecord $read.CertificateFailure -SafeIdentity $reader.SafeIdentity
        $result.Note += " $failure The result cannot say which templates a CA trusted for logon " +
        'publishes.'
    }
    $result.Finding = @(Select-MtAnssiAdRowOutsideRoot -Context $Context -Row @($read.Finding))
    $result.JudgedCount = @($read.Judged).Count
    return $result
}

function Test-MtAnssiAdDeniedBelow {
    <#
    .SYNOPSIS
    Tells whether inheriting deny entries cancel an allow entry on every reached class below.

    .DESCRIPTION
    When the allow entry specifies a class-root ObjectType matching WriteRoot, checks only that
    class below. When it specifies an InheritedObjectType GUID, checks inheriting deny entries for
    all classes or that GUID. When InheritedObjectType is empty, checks each carried descendant
    class reached by the rule (Get-MtAnssiAdRuleTargetGuid) so a deny scoped to the rule's target
    classes cancels the grant without cancelling rights on unrelated classes.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries before it in the DACL.

    .PARAMETER Rule
    The row of Get-MtAnssiAdAceRule that the allow entry matches.

    .PARAMETER ObjectClass
    Every class of the object that carries the entries.

    .PARAMETER WriteRoot
    The result of Get-MtAnssiAdWriteRoot for the allow entry.

    .PARAMETER AttributeGuid
    The attribute the matched rule checks, when the allow entry is on its property set. Empty
    otherwise (see Test-MtAnssiAdDenied).

    .EXAMPLE
    Test-MtAnssiAdDeniedBelow -Ace $ace -Deny $deny -Rule $row -ObjectClass $class -WriteRoot $guid

    Returns $true when inheriting deny entries cancel the allow entry on all reached classes below.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Ace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ObjectClass,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $WriteRoot,
        [AllowEmptyString()] [string] $AttributeGuid = ''
    )

    $targets = @($Ace.InheritedObjectType)
    if ($Ace.ObjectType -and $Ace.ObjectType -eq $WriteRoot) {
        $targets = @($WriteRoot)
    }
    elseif (-not $Ace.InheritedObjectType) {
        $reached = @(Get-MtAnssiAdRuleTargetGuid -Rule $Rule -ObjectClass $ObjectClass)
        if ($reached.Count -gt 0) { $targets = $reached }
    }
    foreach ($guid in $targets) {
        $below = @($Deny | Where-Object {
                $_.Inherits -and $_.InheritedObjectType -in @('', $guid) })
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $Ace -Deny $below -Bit $Rule.Mask `
                    -ClassGuid $guid -AttributeGuid $AttributeGuid)) { return $false }
    }
    return $true
}

function Test-MtAnssiAdDenied {
    <#
    .SYNOPSIS
    Tells whether earlier deny entries take away the right that an allow entry gives.

    .DESCRIPTION
    An allow entry can give a right in two places, and the right is gone only when it is denied in
    each of them (Get-MtAnssiAdCancellingDeny), by one deny entry or by two:

    - on the object itself, unless the right only matters below. Every deny entry that applies
      to the object counts.
    - on the objects below, when a partition root, an organizational unit or a container passes
      the allow entry on. Only a deny entry that these objects inherit too counts, for every
      class or for the class that the allow entry names. One whose object type is the class of
      the root does not: it says nothing about the properties of the objects below.

    Otherwise whoever can change the permissions of a root could hide a right on everything below
    it behind a deny entry that does not reach that far.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries before it in the DACL, those for the objects below only included.

    .PARAMETER Rule
    The row of Get-MtAnssiAdAceRule that the allow entry matches.

    .PARAMETER ObjectClass
    Every class of the object that carries the entries.

    .PARAMETER WriteRoot
    The result of Get-MtAnssiAdWriteRoot for the allow entry.

    .EXAMPLE
    Test-MtAnssiAdDenied -Ace $ace -Deny $deny -Rule $row -ObjectClass $class -WriteRoot $guid

    Returns $false for an inherited entry when the only deny entry stays on the domain root.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Ace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ObjectClass,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $WriteRoot
    )

    $own = Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass
    $isHere = $WriteRoot -eq $own -and
    (Test-MtAnssiAdAceAppliesHere -Ace $Ace -Rule $Rule -ObjectClass $ObjectClass)
    $isBelow = $Ace.Inherits -and @($ObjectClass)[-1] -in 'domainDNS', 'organizationalUnit',
    'configuration', 'dMD', 'container', 'builtinDomain'
    # When the allow entry is on the property set of the rule's attribute, a deny on that
    # attribute cancels it for this rule (Get-MtAnssiAdCancellingDeny).
    $attributeGuid = ''
    if ($Rule.Mask -eq 0x20 -and $Ace.ObjectType -and
        (Get-MtAnssiAdAttributeSet -AttributeGuid ([string]$Rule.ObjectType)) -eq
        [string]$Ace.ObjectType) {
        $attributeGuid = [string]$Rule.ObjectType
    }

    if ($isHere) {
        $here = @($Deny | Where-Object { -not $_.InheritOnly })
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $Ace -Deny $here -Bit $Rule.Mask `
                    -ClassGuid $own -AttributeGuid $attributeGuid)) { return $false }
    }
    if (-not $isBelow) { return $isHere }
    return Test-MtAnssiAdDeniedBelow -Ace $Ace -Deny $Deny -Rule $Rule `
        -ObjectClass $ObjectClass -WriteRoot $WriteRoot -AttributeGuid $attributeGuid
}
