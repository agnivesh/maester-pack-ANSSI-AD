function Add-MtAnssiAdBuiltInAdministrator {
    <#
    .SYNOPSIS
    Adds the built-in Administrator account (RID 500) to a list of privileged accounts.

    .DESCRIPTION
    ANSSI asks that the password of the built-in Administrator account, used as a last resort,
    be changed at least every 3 years like those of the privileged accounts. The account is
    usually a member of Administrators already; when it is not in the list, it is added with
    the group 'Built-in Administrator (RID 500)'. Returns the list.

    Every domain has this account. When it is not among the users Maester collected, the list is
    returned unchanged and the result is marked incomplete: the account is added to Gap and
    Complete becomes false, so the check does not pass.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Add-MtAnssiAdBuiltInAdministrator -Privileged $privileged

    Returns the privileged accounts and the built-in Administrator.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $accounts = @($Privileged.Account)
    $entry = $Privileged.Index.BySid["$($Privileged.DomainSid)-500"]
    if ($null -eq $entry) {
        $Privileged.Gap = @($Privileged.Gap) +
        'the built-in Administrator (RID 500) was not returned'
        $Privileged.Complete = $false
        return $accounts
    }

    $dn = [string]$entry.Item.DistinguishedName
    foreach ($account in $accounts) {
        if ($account.DistinguishedName -eq $dn) { return $accounts }
    }
    return $accounts + [pscustomobject]@{
        DistinguishedName = $dn
        Kind              = $entry.Kind
        Item              = $entry.Item
        Group             = [string[]]@('Built-in Administrator (RID 500)')
        Link              = [string[]]@('BuiltInAdministrator')
    }
}

function Get-MtAnssiAdPrivilegedAccountName {
    <#
    .SYNOPSIS
    Collects the names by which a delegation target can name a service of a privileged account.

    .DESCRIPTION
    Returns Spn, a hashtable whose keys are the service principal names of the accounts, and
    Host, a hashtable whose keys are the host parts of their HOST/ names: the KDC maps cifs/,
    http/ and the other service classes of sPNMappings to HOST/, so a delegation to any of them
    on such a name reaches the account. Host also holds the DNS name and the short name of the
    computer accounts, whether or not they registered HOST/ names. The host part of another
    service principal name is left out: a service account names there the server it runs on,
    which need not be privileged. Hashtable keys ignore case, as the directory does.

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    $names = Get-MtAnssiAdPrivilegedAccountName -Account $privileged.Account

    Returns the two lookups.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account
    )

    $hostName = @{}
    $spn = @{}
    foreach ($item in $Account) {
        $names = @()
        if ($item.Kind -eq 'Computer') { $names = @($item.Item.DnsHostName, $item.Item.Name) }
        foreach ($name in $item.Item.ServicePrincipalName) {
            if (-not $name) { continue }
            $spn[[string]$name] = $true
            if ($name -like 'HOST/*') {
                $names += Get-MtAnssiAdSpnHost -ServicePrincipalName $name
            }
        }
        foreach ($name in $names) {
            if ($name) { $hostName[[string]$name] = $true }
        }
    }
    return [pscustomobject]@{ Host = $hostName; Spn = $spn }
}

function Select-MtAnssiAdPrivilegedSpn {
    <#
    .SYNOPSIS
    Keeps the service principal names that point to a domain controller or to krbtgt.

    .DESCRIPTION
    A service principal name has the form class/host[:port][/name]. A name is kept when its class
    is krbtgt, when its host is one of the domain controller host names given, or when the whole
    name is one of the service principal names of a domain controller account. The last rule
    catches the names that use the GUID of the directory service object of a domain controller,
    such as ldap/<guid>._msdcs.<forest> or the replication service
    E3514235-4B06-11D1-AB04-00C04FC2DCD2/<guid>/<domain>. The comparisons ignore case, because
    the lookups are hashtables. A name without a host part matches no host.

    .PARAMETER ServicePrincipalName
    The service principal names to check.

    .PARAMETER ControllerHost
    A hashtable whose keys are the DNS names and short names of the domain controllers.

    .PARAMETER ControllerSpn
    A hashtable whose keys are the service principal names of the domain controller accounts.

    .EXAMPLE
    Select-MtAnssiAdPrivilegedSpn -ServicePrincipalName $spns -ControllerHost $hosts `
        -ControllerSpn $controllerSpns

    Returns the names that target a domain controller or the krbtgt service.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [string[]] $ServicePrincipalName,

        [Parameter(Mandatory)]
        [hashtable] $ControllerHost,

        [Parameter(Mandatory)]
        [hashtable] $ControllerSpn
    )

    foreach ($spn in $ServicePrincipalName) {
        $parts = ([string]$spn) -split '/'
        $hostName = Get-MtAnssiAdSpnHost -ServicePrincipalName $spn
        $isController = $ControllerHost.ContainsKey($hostName) -or
        $ControllerSpn.ContainsKey([string]$spn)
        if ($parts[0] -eq 'krbtgt' -or $isController) {
            $spn
        }
    }
}

function Get-MtAnssiAdPrivilegedDelegation {
    <#
    .SYNOPSIS
    Finds the accounts allowed to delegate to a domain controller, to the krbtgt service or to a
    service of a privileged account.

    .DESCRIPTION
    Constrained delegation lets an account request service tickets on behalf of a user to the
    services named in its msDS-AllowedToDelegateTo attribute. Returns one object for each account
    of the rows that names a privileged service there: a service on a domain controller (the host
    part of the service principal name is the DNS name or the short name of a domain controller,
    or the whole name is a service principal name of a domain controller account, compared
    without regard to case; or the host part is that of a domain controller of another domain,
    ForeignHost), the krbtgt service, or a service of one of the privileged accounts
    given (Get-MtAnssiAdPrivilegedAccountName). Disabled accounts are returned too.

    Each result has Name, DistinguishedName, Type (Computer when objectClass holds computer,
    otherwise User), Enabled and ProtocolTransition (TRUSTED_TO_AUTH_FOR_DELEGATION, 0x1000000)
    from userAccountControl, both $null when it was not read, Target, the privileged services, and
    TargetLabel, a hashtable from each target on a domain controller without a computer account in
    this domain to what it is.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName, objectClass,
    userAccountControl and msDS-AllowedToDelegateTo.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount; none by default.

    .PARAMETER ForeignHost
    The host names of the domain controllers that have no computer account in this domain, as
    Host of Get-MtAnssiAdForeignController; none by default.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedDelegation -Row $rows -Controller $controllers

    Returns the accounts with their privileged delegation targets.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount,

        [hashtable] $ForeignHost = @{}
    )

    $names = Get-MtAnssiAdControllerName -Controller $Controller
    $label = Add-MtAnssiAdForeignHost -Names $names -ForeignHost $ForeignHost
    $other = Get-MtAnssiAdPrivilegedAccountName -Account $PrivilegedAccount
    foreach ($key in $other.Host.Keys) { $names.Host[$key] = $true }
    foreach ($key in $other.Spn.Keys) { $names.Spn[$key] = $true }

    foreach ($item in $Row) {
        $targets = @(Select-MtAnssiAdPrivilegedSpn -ControllerHost $names.Host `
                -ControllerSpn $names.Spn `
                -ServicePrincipalName $item.Attribute['msDS-AllowedToDelegateTo'])
        if ($targets.Count -eq 0) { continue }

        $uac = @($item.Attribute['userAccountControl'])[0]
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $uac
        $found = [pscustomobject]@{
            Name               = [string]@($item.Attribute['sAMAccountName'])[0]
            DistinguishedName  = $item.DistinguishedName
            Type               = 'User'
            Enabled            = $null
            ProtocolTransition = $null
            Target             = $targets
            TargetLabel        = Get-MtAnssiAdTargetLabel -Target $targets -Label $label
        }
        if (@($item.Attribute['objectClass']) -contains 'computer') { $found.Type = 'Computer' }
        if ($null -ne $flags) {
            $found.Enabled = ($flags -band 0x2) -eq 0
            $found.ProtocolTransition = ($flags -band 0x1000000) -ne 0
        }
        $found
    }
}

function Add-MtAnssiAdPrivilegedTarget {
    <#
    .SYNOPSIS
    Extends the delegations of Get-MtAnssiAdDcDelegation to the services of every privileged
    account.

    .DESCRIPTION
    Returns the result unchanged without Privileged. Otherwise sets Account to the accounts that
    delegate to a domain controller, to krbtgt or to a service of a privileged account, and adds
    TargetGap: why other targets may be privileged too (Format-MtAnssiAdPrivilegedTargetGap),
    empty when the list of privileged accounts is complete or no account has a delegation. The
    gap, and EmptyNote of Privileged when an account has a delegation, are also put before
    ReadNote, and so is RootNote in a child domain. A check that finds nothing
    must not pass with a TargetGap.

    .PARAMETER Result
    The result object of Get-MtAnssiAdDcDelegation.

    .PARAMETER Row
    The rows of the accounts with msDS-AllowedToDelegateTo.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, or $null.

    .PARAMETER ForeignHost
    The host names of the domain controllers without a computer account in this domain, as Host of
    Get-MtAnssiAdForeignController.

    .EXAMPLE
    Add-MtAnssiAdPrivilegedTarget -Result $result -Row $rows -Controller $controllers `
        -Privileged $privileged

    Returns the result, extended.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowNull()] [object] $Privileged,
        [hashtable] $ForeignHost = @{}
    )

    if ($null -eq $Privileged) { return $Result }
    $Result.Account = @(Get-MtAnssiAdPrivilegedDelegation -Row $Row -Controller $Controller `
            -PrivilegedAccount $Privileged.Account -ForeignHost $ForeignHost)
    $gap = Format-MtAnssiAdPrivilegedTargetGap -Privileged $Privileged `
        -DelegationCount @($Row).Count
    if ($gap) { $Result.ReadNote = "$gap $($Result.ReadNote)" }
    if (@($Row).Count -gt 0) { $Result.ReadNote = "$($Privileged.EmptyNote)$($Result.ReadNote)" }
    # A reason why the accounts are not known names the root already.
    if (-not $gap.Contains($Privileged.RootNote)) {
        $Result.ReadNote = "$($Privileged.RootNote)$($Result.ReadNote)"
    }
    $Result.ReadNote = "$($Result.ReadNote) $($Privileged.SearchNote)".Trim()
    return $Result | Add-Member -NotePropertyName TargetGap -NotePropertyValue $gap -PassThru
}

function Get-MtAnssiAdPrivilegedGroupSid {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged groups of ANSSI.

    .DESCRIPTION
    ANSSI's checklist defines the privileged groups as the administrator and operator groups
    that have, or can give themselves, full control over the forest: Administrators
    (S-1-5-32-544), Domain Controllers (RID 516), Schema Admins (518), Enterprise Admins (519),
    Domain Admins (512), Key Admins (526), Enterprise Key Admins (527), Account Operators
    (S-1-5-32-548), Server Operators (S-1-5-32-549), Backup Operators (S-1-5-32-551) and Print
    Operators (S-1-5-32-550). Groups are named by SID, never by name, which a language or an
    administrator can change.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedGroupSid -DomainSid 'S-1-5-21-1-2-3'

    Returns the eleven SIDs.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $builtIn = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
    $domain = @(512, 516, 518, 519, 526, 527) | ForEach-Object { "$DomainSid-$_" }
    return [string[]]@($builtIn + $domain)
}

function Get-MtAnssiAdAbsentPrivilegedGroup {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged groups that the domain holds but that were not returned.

    .DESCRIPTION
    Every domain holds the operator groups and Domain Controllers, and the forest root domain
    holds Schema Admins and Enterprise Admins. The members of a group that was not returned are
    not known. Administrators and Domain Admins are not looked for here: without them the
    privileged accounts are not listed at all. Key Admins and Enterprise Key Admins do not exist
    in older domains: they count when only a search by their SID found them (KeyAdmin).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index and DomainSid.

    .PARAMETER Domain
    The domain, as collected for the Domain category.

    .EXAMPLE
    Get-MtAnssiAdAbsentPrivilegedGroup -Result $privileged -Domain $adState.Domain

    Returns S-1-5-32-550 when Print Operators was not returned.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $Domain
    )

    $expected = @('S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551',
        "$($Result.DomainSid)-516")
    $isChild = Test-MtAnssiAdChildDomain -Domain $Domain
    if (-not $isChild) { $expected += "$($Result.DomainSid)-518", "$($Result.DomainSid)-519" }
    # These two need not exist, but a search without the class found them.
    $expected += @($Result.KeyAdmin | Where-Object {
            $_ -and -not $Result.Index.ByDn.ContainsKey($_.DistinguishedName) } |
            ForEach-Object { $_.Sid })
    $expected | Where-Object { $null -eq $Result.Index.BySid[$_] }
}

function Get-MtAnssiAdPrivilegedListGap {
    <#
    .SYNOPSIS
    Says what the collected data lacks to list every privileged account.

    .DESCRIPTION
    Returns one clause for each sign that a privileged group or account was not returned:

    - a privileged group that the domain always holds is missing: the built-in operator groups and
      Domain Controllers in every domain, and Schema Admins and Enterprise Admins in the forest
      root domain (also when the root of the forest is unknown). Key Admins and Enterprise Key
      Admins may be absent: they come with Windows Server 2016;
    - a group has no SID, so it cannot be told from a privileged one;
    - no user account is privileged, although the built-in Administrator, which cannot be
      deleted, is a member of Administrators by default;
    - memberOf found a member that a group walked does not list
      (Format-MtAnssiAdHiddenMemberGap).

    Administrators and Domain Admins are checked by Complete-MtAnssiAdPrivilegedAccount.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, DomainSid,
    Account, Group and HiddenCount.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Get-MtAnssiAdPrivilegedListGap -Result $result -Domain $adState.Domain

    Returns the clauses, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $Domain
    )

    $gaps = [System.Collections.Generic.List[string]]::new()
    $absent = @(Get-MtAnssiAdAbsentPrivilegedGroup -Result $Result -Domain $Domain)
    if ($absent.Count -gt 0) {
        $gaps.Add("privileged groups that the domain holds were not returned " +
            "($($absent -join ', '))")
    }

    $noSid = $Result.Index.NoSidGroup.Count
    if ($noSid -gt 0) {
        $gaps.Add("$noSid groups were returned without their SID and may be privileged")
    }

    if (@($Result.Account | Where-Object { $_.Kind -eq 'User' }).Count -eq 0) {
        $gaps.Add('no privileged user account was found, although the built-in Administrator is ' +
            'one by default')
    }
    $hidden = Format-MtAnssiAdHiddenMemberGap -Privileged $Result -Group $Result.Group
    if ($hidden) { $gaps.Add($hidden) }
    return [string[]]$gaps.ToArray()
}

function Resolve-MtAnssiAdPrivilegedClosure {
    <#
    .SYNOPSIS
    Resolves every account that the privileged groups reach.

    .DESCRIPTION
    Runs Get-MtAnssiAdGroupReach for each privileged group and merges the accounts with
    ConvertTo-MtAnssiAdPrivilegedAccount. Returns Account, Unresolved (each distinguished name
    that could not be followed, with the privileged groups it was found under), Group (every
    group walked) and UnknownPrimaryGroup (the number of users and computers whose primary
    group was not read). Unresolved members and unknown primary groups mean that the list of
    accounts may be incomplete: a check must then not pass on it.

    .PARAMETER RootGroup
    The privileged groups, as collected for the Groups category.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Resolve-MtAnssiAdPrivilegedClosure -RootGroup $roots -MemberMap $map.Member -Index $index

    Returns the privileged accounts and what could not be resolved.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $RootGroup,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap,

        [Parameter(Mandatory)]
        [hashtable] $Index
    )

    $hits = [System.Collections.Generic.List[object]]::new()
    $missing = [ordered]@{}
    $groupDn = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($root in $RootGroup) {
        $name = [string]$root.Name
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$root.DistinguishedName) `
            -MemberMap $MemberMap -Index $Index
        foreach ($hit in $reach.Account) {
            $hits.Add([pscustomobject]@{ Entry = $hit.Entry; Group = $name; Link = $hit.Link })
        }
        $groupDn.UnionWith([string[]]$reach.Group)
        foreach ($dn in $reach.Unresolved) {
            $key = $dn.ToLowerInvariant()
            if (-not $missing.Contains($key)) {
                $missing[$key] = [pscustomobject]@{ DistinguishedName = $dn; Group = @() }
            }
            $missing[$key].Group = @($missing[$key].Group + $name | Sort-Object -Unique)
        }
    }

    return [pscustomobject]@{
        Account             = @(ConvertTo-MtAnssiAdPrivilegedAccount -Hit $hits.ToArray())
        Unresolved          = @($missing.Values)
        Group               = [string[]]@($groupDn)
        UnknownPrimaryGroup = $Index.UnknownPrimaryGroup.Count
    }
}

function Complete-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Finds the privileged groups in the index and fills the result of
    Get-MtAnssiAdPrivilegedAccount with the accounts they reach.

    .DESCRIPTION
    Looks the privileged groups up by SID. Administrators and Domain Admins exist in every
    domain: when one of them is missing the result gets a Reason and no account. Then resolves
    the closure and sets Account, Unresolved, UnknownPrimaryGroup, Gap (what the collected data
    lacks, from Get-MtAnssiAdPrivilegedListGap, such as a missing operator group) and Complete.
    The Enterprise Admins group of the forest root, seen from a child domain, is not among the
    unresolved members (Get-MtAnssiAdKnownRootGroup), and RootNote, put before ReadNote, names it.
    Administrators or Domain Admins returned without members also count as unresolved
    (Get-MtAnssiAdUnreadCoreGroup), and so do privileged users that only the pack read
    (Get-MtAnssiAdUncollectedMember). Schema Admins or Enterprise Admins returned without members,
    and any nested group without members, is taken as empty, and EmptyNote, put before ReadNote,
    says so.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, MemberMap and DomainSid.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Complete-MtAnssiAdPrivilegedAccount -Result $result -State $adState

    Returns the same object, filled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Result,

        [Parameter(Mandatory)]
        [object] $State
    )

    foreach ($sid in 'S-1-5-32-544', "$($Result.DomainSid)-512") {
        if ($null -eq $Result.Index.BySid[$sid]) {
            $Result.Reason = "The group $sid is not among the groups Maester returned: the " +
            'privileged accounts cannot be listed. A domain always holds it: the identity may ' +
            'lack read access.'
            return $Result
        }
    }

    $rootGroup = foreach ($sid in (Get-MtAnssiAdPrivilegedGroupSid -DomainSid $Result.DomainSid)) {
        $entry = $Result.Index.BySid[$sid]
        if ($null -ne $entry -and $entry.Kind -eq 'Group') { $entry.Item }
    }
    $closure = Resolve-MtAnssiAdPrivilegedClosure -RootGroup @($rootGroup) `
        -MemberMap $Result.MemberMap -Index $Result.Index
    $Result.Account = @($closure.Account)
    $Result.Group = @($closure.Group)
    $known = Get-MtAnssiAdKnownRootGroup -Result $Result -State $State `
        -Unresolved @($closure.Unresolved | ForEach-Object { $_.DistinguishedName })
    $Result.Unresolved = @($closure.Unresolved | Where-Object {
            $_.DistinguishedName -notin $known.DistinguishedName }) +
    @(Get-MtAnssiAdUnreadCoreGroup -Result $Result)
    $Result.Unresolved += @(Get-MtAnssiAdUncollectedMember -Result $Result)
    $Result.UnknownPrimaryGroup = $closure.UnknownPrimaryGroup +
    (Measure-MtAnssiAdUnknownPrimaryUser -Result $Result)
    $Result.EmptyNote = (Get-MtAnssiAdEmptyForestGroupNote -Result $Result) +
    (Format-MtAnssiAdEmptyNestedNote -Privileged $Result -Group $Result.Group `
            -Root @($rootGroup | ForEach-Object { [string]$_.DistinguishedName }))
    $Result.ReadNote = "$($Result.RootNote)$($Result.EmptyNote)$($Result.ReadNote)"
    $Result.Gap = @(Get-MtAnssiAdPrivilegedListGap -Result $Result -Domain $State.Domain) +
    $known.Gap
    $open = @($Result.Unresolved) + @($Result.Gap) + $Result.ListObjectGap -ne ''
    $Result.Complete = $open.Count -eq 0 -and $Result.UnknownPrimaryGroup -eq 0
    Write-Verbose "Privileged accounts: $($Result.Account.Count), complete: $($Result.Complete)"
    return $Result
}

function Get-MtAnssiAdIndexEntryCopy {
    <#
    .SYNOPSIS
    Returns a cached shallow copy of a privileged-account index entry.

    .DESCRIPTION
    Returns a shallow copy of an index entry, keyed by Item.DistinguishedName in Cache so
    shared entries across index tables point to the same copy. Mutates Cache; Entry.Item
    remains shared. Returns $null when Entry is $null, and an uncached copy when
    DistinguishedName is blank.

    .PARAMETER Entry
    The index entry to copy, or $null.

    .PARAMETER Cache
    Hashtable mapping Item.DistinguishedName to previously copied entries; updated in place.

    .EXAMPLE
    $copied = Get-MtAnssiAdIndexEntryCopy -Entry $entry -Cache $entryByItemDn

    Returns a shallow copy of $entry cached by its Item.DistinguishedName.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Entry,

        [Parameter(Mandatory)]
        [hashtable] $Cache
    )

    if ($null -eq $Entry) { return $null }
    $itemDn = [string]$Entry.Item.DistinguishedName
    if (-not $itemDn) { return $Entry.PSObject.Copy() }
    if (-not $Cache.ContainsKey($itemDn)) { $Cache[$itemDn] = $Entry.PSObject.Copy() }
    return $Cache[$itemDn]
}

function Copy-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Copies the result of Get-MtAnssiAdPrivilegedAccount so a caller cannot change the kept result.

    .DESCRIPTION
    The copy is shallow except for the entries of Index: its scalar fields and arrays are its
    own, its tables (MemberMap, PrimaryGroup, HiddenCount, NoMember and the hashtables and lists
    of Index) are new tables, and each index entry is copied once and re-pointed to from ByDn,
    BySid, ByPrimaryGroup, UnknownPrimaryGroup and NoSidGroup, so the tables of a copy stay
    consistent with each other. A caller that replaces Gap, Complete, MemberMap or an index
    table, adds an entry to Index, or fills the SID of an entry it copied
    (Add-MtAnssiAdPackReadGroup), does not change the object it was copied from. The accounts
    in Account, and the Item of each entry, are shared.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, or $null.

    .EXAMPLE
    $copy = Copy-MtAnssiAdPrivilegedAccount -Privileged $privileged

    Returns a copy of $privileged; $null when $privileged is $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Privileged
    )

    if ($null -eq $Privileged) { return $null }
    $copy = $Privileged.PSObject.Copy()
    foreach ($name in 'MemberMap', 'PrimaryGroup', 'HiddenCount') {
        if ($copy.$name -is [System.Collections.IDictionary]) { $copy.$name = $copy.$name.Clone() }
    }
    if ($copy.NoMember -is [System.Collections.Generic.HashSet[string]]) {
        $copy.NoMember = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@($copy.NoMember), [System.StringComparer]::OrdinalIgnoreCase)
    }
    foreach ($name in 'Account', 'Group', 'Gap', 'Unresolved', 'KeyAdmin') {
        if ($null -ne $copy.$name) { $copy.$name = @($copy.$name) }
    }
    if ($null -ne $copy.Index) {
        $entryByItemDn = @{}
        $index = @{}
        foreach ($key in @($copy.Index.Keys)) {
            $value = $copy.Index[$key]
            if ($value -is [System.Collections.IDictionary]) {
                $table = @{}
                foreach ($entryKey in @($value.Keys)) {
                    if ($key -eq 'ByPrimaryGroup') {
                        $list = [System.Collections.Generic.List[object]]::new()
                        foreach ($entry in $value[$entryKey]) {
                            $copied = Get-MtAnssiAdIndexEntryCopy `
                                -Entry $entry -Cache $entryByItemDn
                            $list.Add($copied)
                        }
                        $table[$entryKey] = $list
                    } else {
                        $table[$entryKey] = Get-MtAnssiAdIndexEntryCopy `
                            -Entry $value[$entryKey] -Cache $entryByItemDn
                    }
                }
                $index[$key] = $table
            } elseif ($value -is [System.Collections.Generic.List[object]]) {
                $list = [System.Collections.Generic.List[object]]::new()
                foreach ($entry in $value) {
                    $copied = Get-MtAnssiAdIndexEntryCopy `
                        -Entry $entry -Cache $entryByItemDn
                    $list.Add($copied)
                }
                $index[$key] = $list
            } else {
                $index[$key] = $value
            }
        }
        $copy.Index = $index
    }
    return $copy
}

function Read-MtAnssiAdPrivilegedMember {
    <#
    .SYNOPSIS
    Reads the members of the groups and fills the result of Get-MtAnssiAdPrivilegedAccount.

    .DESCRIPTION
    Reads the members of the groups and the primary groups of the users
    (Read-MtAnssiAdGroupMemberMap), builds the index and finds the privileged accounts
    (Complete-MtAnssiAdPrivilegedAccount). Sets Reason when the read fails.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    The state returned by Get-MtADDomainState, whose categories are there.

    .EXAMPLE
    Read-MtAnssiAdPrivilegedMember -Result $result -State $adState

    Returns the same object, filled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $State
    )

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $map = Read-MtAnssiAdGroupMemberMap -State $State
    } catch {
        $Result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The members of the groups and the primary groups of the users' `
            -SafeIdentity $context.SafeIdentity
        return $Result
    }

    $Result.DomainSid = [string]$State.Domain.DomainSID.Value
    $Result.Index = Get-MtAnssiAdDirectoryIndex -User $State.Users -Computer $State.Computers `
        -Group $State.Groups -PrimaryGroup $map.PrimaryGroup -DomainSid $Result.DomainSid
    $Result.MemberMap = $map.Member
    $Result.NoMember = $map.NoMember
    $Result.HiddenCount = $map.HiddenCount
    $Result.PrimaryGroup = $map.PrimaryGroup
    $Result.KeyAdmin = $map.KeyAdmin
    $Result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The members of the groups and the primary groups of the users'
    return Complete-MtAnssiAdPrivilegedAccount -Result $Result -State $State
}

function Get-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Lists the privileged accounts of the domain, or says why they cannot be listed.

    .DESCRIPTION
    An account is privileged when it is a member of a privileged group of ANSSI
    (Get-MtAnssiAdPrivilegedGroupSid): directly, through nested groups, or through its primary
    group. The users, computers and groups come from Maester; the members of the groups and the
    primary groups of the users from the pack's own read (Read-MtAnssiAdGroupMemberMap), as the
    identity running Maester.

    Returns Reason, Account, Unresolved, UnknownPrimaryGroup, Gap, Complete, ReadNote, EmptyNote
    (the groups taken as empty, part of ReadNote too), Index, MemberMap, NoMember, HiddenCount,
    PrimaryGroup, Group (the groups walked) and DomainSid. Reason is the sentence to skip with
    when the domain, its SID, the users, computers or groups are missing or empty, when
    Administrators or Domain Admins is not among the groups, or when the read fails; Account is
    then empty. Complete is false when a member could not be followed, a primary group was not
    read, or the collected data lacks a privileged group or account that the domain holds (Gap,
    from Get-MtAnssiAdPrivilegedListGap): the list may then miss accounts, and a check must not
    pass on it. In a child domain, the Enterprise Admins group of the forest root does not make
    the list incomplete (Get-MtAnssiAdKnownRootGroup); RootNote, part of ReadNote too, says that
    its members were not checked. It is empty in the forest root domain. Reason starts with it.

    Groups, and accounts privileged only through their primary group, are found by a search, and
    List Object mode can hide an object from it (Get-MtAnssiAdListObjectGap). ListObjectGap says
    that the mode is on, and Complete is then false. SearchNote gives the limit
    that no search can show (Get-MtAnssiAdListContentsLimit), and says when the mode could be on.
    It is not part of ReadNote: only a check that relies on the list gives it. KeyAdmin holds the
    groups of Search-MtAnssiAdKeyAdminGroup.

    The result is kept for the run in a variable of the pack's module, with the ProtocolEvidence
    object it was read for and the configuration signature (its DsHeuristics value, or that
    configuration is missing), as in Read-MtAnssiAdGroupMemberMap. A later call with the same object
    (the same connection) gets a copy of the kept result (Copy-MtAnssiAdPrivilegedAccount), so a
    caller that changes Gap, Complete or a table of the copy does not change the kept result or
    the next call. Any other object reads again. A result with a Reason is not kept, and a call
    without an evidence object never uses or fills the kept result.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain, Users, Computers, Groups and
    Configuration categories.

    .EXAMPLE
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState

    Returns the privileged accounts in $privileged.Account.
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
    $cache = $script:MtAnssiAdPrivilegedCache
    if ($null -ne $cache -and $null -ne $evidence -and $cache.Key -eq $configKey -and
        [object]::ReferenceEquals($cache.Evidence, $evidence)) {
        Write-Verbose 'Privileged accounts taken from this run.'
        return Copy-MtAnssiAdPrivilegedAccount -Privileged $cache.Data
    }

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); Unresolved = @(); UnknownPrimaryGroup = 0
        Gap = @()
        Complete = $false; ReadNote = ''; Index = $null; MemberMap = @{}; DomainSid = ''
        NoMember = $null; HiddenCount = @{}; PrimaryGroup = @{}; Group = @()
        EmptyNote = ''; RootNote = Format-MtAnssiAdForestRootNote -Domain $State.Domain
        ListObjectGap = ''; SearchNote = Get-MtAnssiAdListContentsLimit; KeyAdmin = @()
    }
    if ($null -ne $State) {
        $listObject = Get-MtAnssiAdListObjectGap -State $State
        $result.ListObjectGap = $listObject.Gap
        $result.SearchNote = "$($result.SearchNote) $($listObject.Note)".Trim()
    }
    $result.Reason = Get-MtAnssiAdRodcStateReason -State $State `
        -Name 'Users', 'Computers', 'Groups'
    if (-not $result.Reason) {
        $result = Read-MtAnssiAdPrivilegedMember -Result $result -State $State
    }
    if ($result.Reason) { $result.Reason = "$($result.RootNote)$($result.Reason)" }
    if ($null -ne $evidence -and -not $result.Reason) {
        $script:MtAnssiAdPrivilegedCache = [pscustomobject]@{
            Evidence = $evidence; Key = $configKey; Data = $result }
        return Copy-MtAnssiAdPrivilegedAccount -Privileged $result
    }
    return $result
}

function Get-MtAnssiAdPrivilegedColumn {
    <#
    .SYNOPSIS
    Returns the columns of the result table of a check of the privileged accounts.

    .DESCRIPTION
    Account, Type and Enabled come first, then the columns of the check, then the privileged
    groups that reach the account.

    .PARAMETER Column
    The columns of the check, as for ConvertTo-MtAnssiAdMarkdownTable.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedColumn -Column ([ordered]@{ 'Password last set' = { ... } })

    Returns the ordered columns.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [System.Collections.IDictionary] $Column = [ordered]@{}
    )

    $all = [ordered]@{
        'Account' = { $_.Item.SamAccountName }
        'Type'    = { $_.Kind }
        'Enabled' = { $_.Item.Enabled }
    }
    foreach ($name in $Column.Keys) { $all[$name] = $Column[$name] }
    $all['Privileged through'] = { $_.Group -join ', ' }
    return $all
}

function Get-MtAnssiAdPrivilegedGpo {
    <#
    .SYNOPSIS
    Reads the group policy objects that apply to privileged accounts through their containers.

    .DESCRIPTION
    Reads the gPLink and gPOptions attributes of the domain root and of every container above the
    given accounts (with their owner and DACL, read by Get-MtAnssiAdObjectSecurity), works out the
    GPOs that apply with Get-MtAnssiAdAppliedGpo, adds those linked to the given sites
    (Get-MtAnssiAdSiteGpo), and reads the owner, DACL and display name of each GPO of the domain.
    A gPLink that the identity cannot read is omitted by the directory like an empty one (MS-ADTS
    3.1.1.4.3), so the GPOs found can be fewer than those that apply. Most containers have no
    link, so a missing one says nothing; but the domain root and OU=Domain Controllers hold one by
    default, and NoLink names these when the same read returned none. Returns an object with Gpo
    (the GPOs read, each with DisplayName, empty when it was not read, and LinkedAt, the
    distinguished names of the containers and sites read that link it with an enabled link),
    OutsideGpoCount (the
    number of GPOs of another domain, which are not read), OutsideAccount (the accounts of other
    domains) UnreadLink (the containers whose gPLink was not read to its end) and MissingContainer
    (the containers that were not found), for the caller to count as not assessed. A link can
    outlive its GPO: one that was not found is returned with its Problem and Ace $null, for the
    caller to count as not assessed. Throws when a read fails.

    .PARAMETER Account
    The distinguished names of the privileged accounts.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ProtocolEvidence
    The protocol evidence of the collected state, used to open the LDAP connection.

    .PARAMETER SiteDn
    The sites whose linked GPOs apply to some of the accounts.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedGpo -Account $dns -DomainDn $domainDn -ProtocolEvidence $evidence

    Returns the GPOs applied to the accounts.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Account,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [Parameter(Mandatory)]
        [object] $ProtocolEvidence,

        [AllowEmptyCollection()]
        [string[]] $SiteDn = @()
    )

    $container = @(Get-MtAnssiAdParentContainer -DistinguishedName $Account -DomainDn $DomainDn) +
    @($DomainDn)
    $containerObject = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $container `
            -Attribute @('gPLink', 'gPOptions') -ProtocolEvidence $ProtocolEvidence)
    $result = Get-MtAnssiAdAppliedGpo -DistinguishedName $Account -Container $containerObject `
        -DomainDn $DomainDn
    # These two hold a link by default, so none means that the attribute is not readable.
    $noLink = @($containerObject | Where-Object {
            $_.DistinguishedName -in $DomainDn, "OU=Domain Controllers,$DomainDn" -and
            $null -ne $_.Attribute -and -not @($_.Attribute['gPLink'])[0] })
    $applied = @($result.Gpo)
    $inside = @($applied | Where-Object {
            Test-MtAnssiAdDnInDomain -DistinguishedName $_.DistinguishedName -DomainDn $DomainDn
        })
    # Which containers and sites link each GPO, from the gPLink values already read.
    $linkedAt = @{}
    foreach ($containerItem in $containerObject) {
        if ($null -eq $containerItem.Attribute) { continue }
        $link = ConvertFrom-MtAnssiAdGpLink -Value ([string]@($containerItem.Attribute['gPLink'])[0])
        foreach ($item in $link.Link) {
            if ($item.Disabled) { continue }
            [string[]]$existing = if ($linkedAt.ContainsKey($item.Gpo)) { @($linkedAt[$item.Gpo]) } else { @() }
            $linkedAt[$item.Gpo] = @($existing + @($containerItem.DistinguishedName) |
                Select-Object -Unique)
        }
    }
    $site = Get-MtAnssiAdSiteGpo -SiteDn $SiteDn -ProtocolEvidence $ProtocolEvidence
    foreach ($gpoDnKey in @($site.ByGpo.Keys)) {
        $linkedAt[$gpoDnKey] = @(@($linkedAt[$gpoDnKey]) + @($site.ByGpo[$gpoDnKey]) |
            Select-Object -Unique)
    }
    $siteInside, $siteOutside = $site.Gpo.Where({
            Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $DomainDn }, 'Split')
    $gpoDn = @(@($inside | ForEach-Object { $_.DistinguishedName }) + @($siteInside) |
            Sort-Object -Unique)
    $gpo = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $gpoDn `
            -Attribute @('displayName') -ProtocolEvidence $ProtocolEvidence)
    $named = foreach ($item in $gpo) {
        $copy = $item.PSObject.Copy()
        $displayName = ''
        if ($null -ne $item.Attribute) {
            $displayName = [string]@($item.Attribute['displayName'])[0]
        }
        $copy | Add-Member -NotePropertyName DisplayName -NotePropertyValue $displayName
        $copy | Add-Member -NotePropertyName LinkedAt `
            -NotePropertyValue ([string[]]@($linkedAt[[string]$item.DistinguishedName] |
                    Where-Object { $_ }))
        $copy
    }

    $outside = @($applied | ForEach-Object { $_.DistinguishedName } |
            Where-Object { $_ -notin $inside.DistinguishedName })
    return [PSCustomObject]@{
        Gpo             = @($named)
        OutsideAccount  = $result.OutsideAccount
        OutsideGpoCount = @($outside + @($siteOutside) | Sort-Object -Unique).Count
        UnreadLink      = @($result.UnreadLink) + @($site.UnreadLink)
        NoLink          = [string[]]@($noLink | ForEach-Object { $_.DistinguishedName })
        MissingContainer = $result.MissingContainer
    }
}

function Get-MtAnssiAdPrivilegedPasswordPolicy {
    <#
    .SYNOPSIS
    Finds the password policy that applies to each privileged user account and its weaknesses.

    .DESCRIPTION
    Joins each account to the row the pack read for it (msDS-ResultantPSO), by distinguished
    name without regard to case. An account with a resultant fine-grained password policy (PSO)
    gets that PSO, looked up among the PSOs Maester collected; an account without one gets the
    domain password policy, unless the identity cannot read PSOs (PsoReadable is false): its PSO
    is then unknown and it is not assessed. Returns ByDomain (the number of accounts judged by
    the domain policy), Finding (the accounts whose policy is weak, each with Policy
    and Weakness properties added) and Unassessed (the accounts the read did not return, whose
    PSO is not among the PSOs Maester collected, or whose policy values were not read).

    .PARAMETER Account
    The privileged user accounts.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdapByDn with msDS-ResultantPSO.

    .PARAMETER Pso
    The PSOs, as collected for the FineGrainedPasswordPolicies category.

    .PARAMETER Domain
    The domain, as collected for the Domain category (MinPwdLength, MaxPwdAge).

    .PARAMETER PsoReadable
    Whether the identity can read PSOs, from Read-MtAnssiAdResultantPolicy.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedPasswordPolicy -Account $users -Row $read.Row -Pso $psos `
        -Domain $domain -PsoReadable $read.PsoReadable

    Returns Finding, Unassessed and ByDomain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Pso,
        [Parameter(Mandatory)] [object] $Domain,
        [Parameter(Mandatory)] [bool] $PsoReadable
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $psoByDn = @{}
    foreach ($item in $Pso) { $psoByDn[[string]$item.DistinguishedName] = $item }
    $domainPolicy = $null
    if ($PsoReadable) {
        $domainPolicy = [pscustomobject]@{
            Name = 'Domain password policy'; MinPwdLength = $Domain.MinPwdLength
            MaxPwdAge = $Domain.MaxPwdAge
        }
    }

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    $byDomain = 0
    foreach ($item in $Account) {
        $policy = Resolve-MtAnssiAdResultantPolicy -Row $rowByDn[[string]$item.DistinguishedName] `
            -PsoByDn $psoByDn -DomainPolicy $domainPolicy
        $weakness = $null
        if ($null -ne $policy) {
            $byDomain += [int][object]::ReferenceEquals($policy, $domainPolicy)
            $weakness = Get-MtAnssiAdPasswordPolicyWeakness -MinLength $policy.MinPwdLength `
                -MaxAge $policy.MaxPwdAge
        }
        if ($null -eq $weakness) {
            $unassessed++
        } elseif ($weakness.Weakness.Count -gt 0) {
            $finding.Add(($item | Select-Object -Property * |
                    Add-Member -NotePropertyName Policy -NotePropertyValue $policy.Name -PassThru |
                    Add-Member -NotePropertyName Weakness -NotePropertyValue $weakness.Weakness `
                        -PassThru))
        }
    }
    return [pscustomobject]@{
        Finding = $finding.ToArray(); Unassessed = $unassessed; ByDomain = $byDomain
    }
}

function Get-MtAnssiAdPrivilegedSid {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged accounts and groups of the domain.

    .DESCRIPTION
    Takes the privileged accounts and the groups walked from the result of
    Get-MtAnssiAdPrivilegedAccount and returns their SIDs, read from its index. An object whose SID
    was not read, or that the index does not hold, is left out. Each SID is returned once.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedSid -Privileged $privileged

    Returns the SIDs, such as S-1-5-21-1-2-3-1104.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $byDn = $Privileged.Index.ByDn
    $found = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $byDn) { return [string[]]@() }

    $names = @(@($Privileged.Account | ForEach-Object { [string]$_.DistinguishedName }) +
        @($Privileged.Group | ForEach-Object { [string]$_ }))
    foreach ($name in $names) {
        $sid = [string]$byDn[$name].Sid
        if ($sid) { $null = $found.Add($sid) }
    }
    return [string[]]@($found)
}

function Get-MtAnssiAdPrivilegedSite {
    <#
    .SYNOPSIS
    Lists the sites that hold a domain controller of the domain.

    .DESCRIPTION
    Domain controllers are members of the privileged group Domain Controllers, and a GPO linked
    to their site applies to them. The site is read from the distinguished name of the entry of
    each domain controller in the Configuration partition (CN=NTDS Settings,CN=<server>,
    CN=Servers,CN=<site>,CN=Sites,...). The site of the workstation of an administrator depends
    on its address, so it is not known. Returns the distinguished names, each once.

    .PARAMETER DomainController
    The domain controllers of the forest, as collected for the DomainControllers category.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedSite -DomainController $adState.DomainControllers -DomainDn 'DC=x'

    Returns, for example, CN=Paris,CN=Sites,CN=Configuration,DC=x.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $DomainController) {
        $isHere = Test-MtAnssiAdDnInDomain -DomainDn $DomainDn `
            -DistinguishedName ([string]$entry.ServerReference)
        $site = [regex]::Match([string]$entry.DistinguishedName,
            '(?<=[^\\](?:\\\\)*),CN=Servers,(CN=.+,CN=Sites,CN=Configuration,.+)$', 'IgnoreCase')
        if ($isHere -and $site.Success -and $seen.Add($site.Groups[1].Value)) {
            $site.Groups[1].Value
        }
    }
}

function Get-MtAnssiAdWalkRoot {
    <#
    .SYNOPSIS
    Returns the distinguished names of the groups whose members the privileged checks walk.

    .DESCRIPTION
    These are the privileged groups of ANSSI (Get-MtAnssiAdPrivilegedGroupSid) and Protected Users
    (RID 525), found by SID among the groups Maester collected, and DnsAdmins, which has no fixed
    RID and is found by its account name.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .EXAMPLE
    Get-MtAnssiAdWalkRoot -State $adState

    Returns the distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $domainSid = [string]$State.Domain.DomainSID.Value
    if (-not $domainSid) { return [string[]]@() }
    $sids = @(Get-MtAnssiAdPrivilegedGroupSid -DomainSid $domainSid) + "$domainSid-525"
    $roots = foreach ($group in $State.Groups) {
        $isDnsAdmins = $group.SamAccountName -eq 'DnsAdmins'
        if ($isDnsAdmins -or [string]$group.Sid.Value -in $sids) {
            [string]$group.DistinguishedName
        }
    }
    return [string[]]@($roots)
}

function Select-MtAnssiAdCountedPrivilegedAccount {
    <#
    .SYNOPSIS
    Returns the privileged accounts that ANSSI counts against its limit.

    .DESCRIPTION
    ANSSI's count leaves out the built-in Administrator account (RID 500) and the domain
    controller accounts, and counts each account once even when several privileged groups reach
    it (Get-MtAnssiAdPrivilegedAccount already returns each account once; in one domain a
    sAMAccountName is unique, so ANSSI's two ways to count give the same number). Returns those
    accounts.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Select-MtAnssiAdCountedPrivilegedAccount -Privileged $privileged -Controller $controllers

    Returns the accounts to count.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller
    )

    $skip = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Controller) { $null = $skip.Add([string]$item.DistinguishedName) }
    $builtIn = "$($Privileged.DomainSid)-500"

    foreach ($account in $Privileged.Account) {
        $isBuiltIn = [string]$account.Item.Sid.Value -eq $builtIn
        if (-not $isBuiltIn -and -not $skip.Contains([string]$account.DistinguishedName)) {
            $account
        }
    }
}

function Get-MtAnssiAdBroadEntryDetail {
    <#
    .SYNOPSIS
    Determines the Type and Enabled state for a broad-SID principal.

    .DESCRIPTION
    Broad-SID user accounts (such as Guest, RID 501) are reported as 'Broad account' with their
    real Enabled state from Index when available, while broad groups and well-known principals are
    reported as 'Broad group' with Enabled 'N/A'.

    .PARAMETER Key
    The distinguished name or key of the broad principal.

    .PARAMETER Sid
    The SID of the broad principal.

    .PARAMETER Index
    The directory index from Get-MtAnssiAdPrivilegedAccount, or $null.

    .EXAMPLE
    Get-MtAnssiAdBroadEntryDetail -Key $dn -Sid $sid -Index $Privileged.Index

    Returns Type and Enabled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [string] $Key,
        [AllowNull()] [string] $Sid,
        [AllowNull()] [hashtable] $Index
    )

    $entry = if ($null -ne $Index -and $Key) { $Index.ByDn[$Key] } else { $null }
    $isUser = ($null -ne $entry -and $entry.Kind -eq 'User') -or
        ($Sid -match '^S-1-5-21-\d+-\d+-\d+-501$')
    if (-not $isUser) {
        return [pscustomobject]@{ Type = 'Broad group'; Enabled = 'N/A' }
    }
    $enabled = if ($null -ne $entry) { $entry.Item.Enabled } else { $null }
    return [pscustomobject]@{ Type = 'Broad account'; Enabled = $enabled }
}

function Get-MtAnssiAdPrivilegedBroadGroupMember {
    <#
    .SYNOPSIS
    Groups broad default principals found in privileged groups and resolves their names.

    .DESCRIPTION
    Deduplicates entries from Broad of Get-MtAnssiAdTrustedReach by distinguished name (or SID
    when the distinguished name is empty), resolves friendly names from TrusteeName and
    well-known broad SIDs, and returns one object per broad group or principal.

    .PARAMETER Broad
    The Broad entries returned by Get-MtAnssiAdTrustedReach.

    .PARAMETER TrusteeName
    A hashtable mapping SIDs to account or group names, as returned by Get-MtAnssiAdTrusteeName.

    .PARAMETER Index
    The directory index from Get-MtAnssiAdPrivilegedAccount, or $null.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedBroadGroupMember -Broad $reach.Broad -TrusteeName $trusteeName

    Returns the deduplicated broad group findings.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Broad,

        [Parameter(Mandatory)]
        [hashtable] $TrusteeName,

        [AllowNull()]
        [hashtable] $Index = $null
    )

    $nameMap = @{
        'S-1-1-0'      = 'Everyone'
        'S-1-5-2'      = 'Network'
        'S-1-5-4'      = 'Interactive'
        'S-1-5-7'      = 'Anonymous Logon'
        'S-1-5-11'     = 'Authenticated Users'
        'S-1-5-32-545' = 'Users'
        'S-1-5-32-546' = 'Guests'
        'S-1-5-32-554' = 'Pre-Windows 2000 Compatible Access'
    }
    foreach ($key in $TrusteeName.Keys) { $nameMap[$key] = $TrusteeName[$key] }

    $byKey = [ordered]@{}
    foreach ($item in $Broad) {
        $key = [string]@($item.Dn, $item.Sid | Where-Object { $_ } | Select-Object -First 1)
        $sid = [string]$item.Sid
        $label = [string]@($nameMap[$sid], $sid, $key |
                Where-Object { $_ } | Select-Object -First 1)
        if (-not $byKey.Contains($key)) {
            $detail = Get-MtAnssiAdBroadEntryDetail -Key $key -Sid $sid -Index $Index
            $byKey[$key] = [pscustomobject]@{
                DistinguishedName = $key
                Member            = $label
                Type              = $detail.Type
                Enabled           = $detail.Enabled
                Group             = [System.Collections.Generic.List[string]]::new()
            }
        }
        $byKey[$key].Group.Add([string]$item.Group)
    }

    foreach ($entry in $byKey.Values) {
        [pscustomobject]@{
            DistinguishedName = $entry.DistinguishedName
            Member            = $entry.Member
            Type              = $entry.Type
            Enabled           = $entry.Enabled
            Group             = @($entry.Group | Sort-Object -Unique)
        }
    }
}

function Get-MtAnssiAdExemptControllerDn {
    <#
    .SYNOPSIS
    Returns the distinguished names of writable domain controllers to exempt.

    .DESCRIPTION
    Only writable domain controllers with SERVER_TRUST_ACCOUNT (0x2000) in userAccountControl
    are exempted. Read-only domain controllers (RODCs), workstations with primaryGroupID 516
    alone, and computers with unreadable userAccountControl (even when an NTDS Settings entry
    reports IsReadOnly as false, which Maester also does when IsReadOnly is unreadable) are not
    exempted.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Get-MtAnssiAdExemptControllerDn -Controller $controllers

    Returns a HashSet of exempted distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]], [object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $set = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Controller) {
        if ($item.Type -ne 'Writable') { continue }
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.Computer.UserAccountControl
        if ($null -eq $flags -or ($flags -band 0x2000) -eq 0) { continue }
        $dn = [string]$item.DistinguishedName
        if ($dn) { $null = $set.Add($dn) }
    }
    return , $set
}

function Test-MtAnssiAdManagedServiceAccountItem {
    <#
    .SYNOPSIS
    Tests whether a privileged computer-kind account is a managed service account.

    .DESCRIPTION
    Checks the distinguished name against the collected ServiceAccounts set and checks
    ObjectClass (from Maester or ClassByDn) for msDS-GroupManagedServiceAccount,
    msDS-ManagedServiceAccount, or msDS-DelegatedManagedServiceAccount.

    .PARAMETER Account
    An account entry from Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER ManagedDn
    A HashSet of distinguished names from the ServiceAccounts category.

    .PARAMETER ClassByDn
    Optional hashtable mapping distinguished names to objectClass arrays.

    .EXAMPLE
    Test-MtAnssiAdManagedServiceAccountItem -Account $account -ManagedDn $managedDn

    Returns $true when the account is a gMSA, sMSA, or dMSA.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Account,
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ManagedDn,
        [hashtable] $ClassByDn = @{}
    )

    $dn = [string]$Account.DistinguishedName
    if ($ManagedDn.Contains($dn)) { return $true }
    $msaClasses = @(
        'msDS-GroupManagedServiceAccount',
        'msDS-ManagedServiceAccount',
        'msDS-DelegatedManagedServiceAccount'
    )
    $classes = @($Account.Item.ObjectClass | Where-Object { $_ })
    if ($classes.Count -eq 0 -and $dn -and $ClassByDn.ContainsKey($dn)) {
        $classes = @($ClassByDn[$dn])
    }
    foreach ($cls in $classes) {
        if ($cls -in $msaClasses) { return $true }
    }
    return $false
}

function Get-MtAnssiAdCandidateObjectClass {
    <#
    .SYNOPSIS
    Reads objectClass for privileged non-DC computers missing it in Maester data.

    .DESCRIPTION
    Maester Computers entries do not include objectClass, and ServiceAccounts may only list
    group managed service accounts. For any privileged computer account not exempted as a
    writable DC, not in ServiceAccounts, and lacking ObjectClass, queries objectClass via LDAP
    and returns ClassByDn and Failed (DNs whose objectClass could not be read).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER ServiceAccount
    The managed service accounts, as collected for the ServiceAccounts category.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdCandidateObjectClass -Privileged $p -Controller $c -Evidence $ev

    Returns ClassByDn and Failed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $ServiceAccount = @(),
        [AllowNull()] [object] $Evidence
    )

    $controllerDn = Get-MtAnssiAdExemptControllerDn -Controller $Controller
    $managedDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($ServiceAccount | ForEach-Object { [string]$_.DistinguishedName } |
            Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $need = @($Privileged.Account | Where-Object {
            $dn = [string]$_.DistinguishedName
            $_.Kind -eq 'Computer' -and -not $controllerDn.Contains($dn) -and
            -not $managedDn.Contains($dn) -and
            @($_.Item.ObjectClass | Where-Object { $_ }).Count -eq 0
        } | ForEach-Object { [string]$_.DistinguishedName } | Where-Object { $_ })

    $classByDn = @{}
    $failed = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    if ($need.Count -eq 0) {
        return [pscustomobject]@{ ClassByDn = $classByDn; Failed = $failed }
    }
    try {
        $rows = @(Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $need `
                -Attribute 'objectClass')
        foreach ($row in $rows) {
            $classes = @($row.Attribute['objectClass'] | Where-Object { $_ })
            if ($classes.Count -gt 0) { $classByDn[[string]$row.DistinguishedName] = $classes }
        }
    } catch {
        Write-Verbose "Could not read objectClass for privileged computers: $_"
    }
    foreach ($dn in $need) {
        if (-not $classByDn.ContainsKey($dn)) { $null = $failed.Add($dn) }
    }
    return [pscustomobject]@{ ClassByDn = $classByDn; Failed = $failed }
}

function Test-MtAnssiAdUnassessedComputer {
    <#
    .SYNOPSIS
    Tests whether a privileged computer account cannot be assessed reliably.

    .DESCRIPTION
    Returns $true when userAccountControl could not be read (cannot distinguish writable DC from
    RODC or workstation), when objectClass could not be read (cannot rule out MSA), or when a
    broad group is present and the computer has no readable SID to check direct reach.

    .PARAMETER UserAccountControl
    Parsed userAccountControl flags, or $null when unreadable.

    .PARAMETER Sid
    The computer account SID string.

    .PARAMETER HasBroadGroup
    Whether at least one broad group is present in privileged groups.

    .PARAMETER UnreadClassDn
    Optional HashSet of distinguished names whose objectClass could not be read.

    .PARAMETER DistinguishedName
    The distinguished name of the computer account.

    .EXAMPLE
    Test-MtAnssiAdUnassessedComputer -UserAccountControl $uac -Sid $sid -HasBroadGroup $false

    Returns $true when the computer must be marked unassessed.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $UserAccountControl,
        [AllowNull()] [string] $Sid,
        [Parameter(Mandatory)] [bool] $HasBroadGroup,
        [AllowNull()] [System.Collections.Generic.HashSet[string]] $UnreadClassDn = $null,
        [AllowNull()] [string] $DistinguishedName = ''
    )

    if ($null -eq $UserAccountControl) { return $true }
    if ($null -ne $UnreadClassDn -and $UnreadClassDn.Contains($DistinguishedName)) { return $true }
    if ($HasBroadGroup -and -not $Sid) { return $true }
    return $false
}

function Get-MtAnssiAdPrivilegedBroadAndComputerMember {
    <#
    .SYNOPSIS
    Finds non-DC computer accounts and broad default groups in privileged groups.

    .DESCRIPTION
    Exempts writable domain controllers (from Controller) and excludes managed service accounts
    (gMSA, sMSA, dMSA). When a broad group is present in Reach.Broad, non-DC computers only
    reached through a broad group are omitted so the broad group is reported once instead of
    flooding the result; non-DC computers with unreadable userAccountControl, unreadable
    objectClass, or without a SID when a broad group is present are returned in Unassessed.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Reach
    The result of Get-MtAnssiAdTrustedReach.

    .PARAMETER TrusteeName
    A hashtable mapping SIDs to account or group names, as returned by Get-MtAnssiAdTrusteeName.

    .PARAMETER ServiceAccount
    The managed service accounts, as collected for the ServiceAccounts category.

    .PARAMETER ClassByDn
    Optional hashtable mapping distinguished names to objectClass arrays.

    .PARAMETER UnreadClassDn
    Optional HashSet of distinguished names whose objectClass could not be read.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedBroadAndComputerMember -Privileged $p -Controller $c -Reach $r `
        -TrusteeName $t

    Returns Finding and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [Parameter(Mandatory)] [object] $Reach,
        [Parameter(Mandatory)] [hashtable] $TrusteeName,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $ServiceAccount = @(),
        [hashtable] $ClassByDn = @{},
        [AllowNull()] [System.Collections.Generic.HashSet[string]] $UnreadClassDn = $null
    )

    $controllerDn = Get-MtAnssiAdExemptControllerDn -Controller $Controller
    $managedDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($ServiceAccount | ForEach-Object { [string]$_.DistinguishedName } |
            Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $reachSid = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Reach.Sid | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $broadGroups = @($Reach.Broad | Where-Object {
            (Get-MtAnssiAdBroadEntryDetail -Key ([string]$_.Dn) -Sid ([string]$_.Sid) `
                    -Index $Privileged.Index).Type -eq 'Broad group'
        })
    $hasBroad = $broadGroups.Count -gt 0

    $findings = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[object]]::new()
    $computers = @($Privileged.Account | Where-Object {
            $_.Kind -eq 'Computer' -and
            -not $controllerDn.Contains([string]$_.DistinguishedName) -and
            -not (Test-MtAnssiAdManagedServiceAccountItem -Account $_ -ManagedDn $managedDn `
                    -ClassByDn $ClassByDn)
        })
    foreach ($account in $computers) {
        $dn = [string]$account.DistinguishedName
        $sid = [string]$account.Item.Sid.Value
        $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $account.Item.UserAccountControl
        if (Test-MtAnssiAdUnassessedComputer -UserAccountControl $uac -Sid $sid `
                -HasBroadGroup $hasBroad -UnreadClassDn $UnreadClassDn -DistinguishedName $dn) {
            $unassessed.Add($account); continue
        }
        if ($hasBroad -and -not $reachSid.Contains($sid)) { continue }
        $member = [string]@($account.Item.SamAccountName, $account.Item.Name,
            $dn | Where-Object { $_ } | Select-Object -First 1)
        $findings.Add([pscustomobject]@{
                DistinguishedName = $dn
                Member            = $member
                Type              = 'Computer'
                Enabled           = $account.Item.Enabled
                Group             = @($account.Group | Sort-Object -Unique)
            })
    }
    foreach ($broad in (Get-MtAnssiAdPrivilegedBroadGroupMember -Broad @($Reach.Broad) `
                -TrusteeName $TrusteeName -Index $Privileged.Index)) {
        $findings.Add($broad)
    }
    return [pscustomobject]@{
        Finding    = @($findings)
        Unassessed = @($unassessed)
    }
}

function Read-MtAnssiAdPackGroupReach {
    <#
    .SYNOPSIS
    Completes the directory index with pack-read groups and walks trusted reach.

    .DESCRIPTION
    Calls Add-MtAnssiAdPackReadGroup to add groups that Maester did not return, then walks
    trusted reach with Get-MtAnssiAdTrustedReach. Returns Reason (to skip with on read failure)
    and Reach.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdPackGroupReach -Privileged $privileged -State $adState

    Returns Reason and Reach.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $State
    )

    $reason = $null
    try {
        Add-MtAnssiAdPackReadGroup -Privileged $Privileged -Evidence $State.ProtocolEvidence
    } catch {
        $context = Get-MtAnssiAdReadContext -State $State
        $reason = (Format-MtAnssiAdReadFailure -ErrorRecord $_ `
                -Subject 'The groups that Maester did not return in full' `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
    }
    $reach = Get-MtAnssiAdTrustedReach -Privileged $Privileged
    return [pscustomobject]@{ Reason = $reason; Reach = $reach }
}

function Get-MtAnssiAdBroadMemberDoubt {
    <#
    .SYNOPSIS
    Builds the doubt text for broad-group and non-DC computer membership checks.

    .DESCRIPTION
    Includes broad groups and any privileged members newly resolved by Add-MtAnssiAdPackReadGroup
    in Placed so Get-MtAnssiAdMemberListDoubt does not falsely flag them as unresolved, while
    keeping still-unresolved members, unread core groups (NoMember), PackReadReason, and any
    Reach.NoSid entries as assessment gaps.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Reach
    The result of Get-MtAnssiAdTrustedReach.

    .PARAMETER PackReadReason
    Optional read-failure reason from Read-MtAnssiAdPackGroupReach.

    .EXAMPLE
    Get-MtAnssiAdBroadMemberDoubt -Privileged $privileged -Reach $reach

    Returns the doubt string, or an empty string when none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [object] $Reach,
        [AllowEmptyString()] [string] $PackReadReason = ''
    )

    $stillOpen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Reach.Unresolved | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $resolved = @($Privileged.Unresolved | ForEach-Object { [string]$_.DistinguishedName } |
            Where-Object { $_ -and -not $stillOpen.Contains($_) -and
                ($null -eq $Privileged.NoMember -or -not $Privileged.NoMember.Contains($_)) })
    $placed = @($Reach.Broad | ForEach-Object { [string]$_.Dn } | Where-Object { $_ }) +
        $resolved
    $doubt = Get-MtAnssiAdMemberListDoubt -Privileged $Privileged -Placed $placed `
        -CountPrimaryGroup
    $noSidNote = ''
    if (@($Reach.NoSid).Count -gt 0) {
        $noSidNames = @($Reach.NoSid | Select-Object -First 3 |
                ForEach-Object { Get-MtSafeMarkdown $_ }) -join ', '
        $more = if ($Reach.NoSid.Count -gt 3) { ", and $($Reach.NoSid.Count - 3) more" }
        $noSidNote = "$($Reach.NoSid.Count) member(s) of privileged groups could not be " +
        "checked for a broad SID because their SID was not read ($noSidNames$more)."
    }
    return [string](@($PackReadReason, $doubt, $noSidNote) -ne '' -join ' ')
}
