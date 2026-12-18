function Get-MtAnssiAdKrbtgtLink {
    <#
    .SYNOPSIS
    Tells for each linked krbtgt account whether a read-only domain controller links to it.

    .DESCRIPTION
    The account of a read-only domain controller (RODC) has PARTIAL_SECRETS_ACCOUNT (0x4000000)
    in userAccountControl (MS-ADTS 6.1.1.3.2), and setting this flag needs the right
    DS-Install-Replica on the domain (MS-SAMR 3.1.1.8.10). No such check protects
    msDS-KrbTgtLink: whoever can write a computer account can point it to an orphan. So only the
    link of an account with the flag counts.

    Returns a table by distinguished name, without regard to case. Each value has Rodc (an RODC
    links to the account), Unread (an account whose flags were not read links to it) and Other
    (the distinguished names of the holders that are not an RODC).

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with msDS-KrbTgtLink and userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdKrbtgtLink -Row $rows

    Returns the table of the linked accounts.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $table = @{}
    foreach ($item in $Row) {
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        foreach ($dn in $item.Attribute['msDS-KrbTgtLink']) {
            if (-not $dn) { continue }
            if (-not $table.ContainsKey($dn)) {
                $table[$dn] = [pscustomobject]@{ Rodc = $false; Unread = $false; Other = @() }
            }
            if ($null -eq $flags) {
                $table[$dn].Unread = $true
            } elseif (($flags -band 0x04000000) -ne 0) {
                $table[$dn].Rodc = $true
            } else {
                $table[$dn].Other += [string]$item.DistinguishedName
            }
        }
    }
    return $table
}

function Get-MtAnssiAdRodcControl {
    <#
    .SYNOPSIS
    Adds the read-only domain controller rules to the dangerous rights found on controllers.

    .DESCRIPTION
    The principal named in the managedBy attribute of a read-only domain controller (RODC) is a
    local administrator of it, so it can read the secrets the RODC caches. The rights found by
    Get-MtAnssiAdAceControl are returned with the right to write managedBy raised to level 1 on
    RODCs and the right to write the reveal lists (Get-MtAnssiAdRevealRule) left out elsewhere,
    followed by a level 1 ManagedBy row for each RODC with a manager that is not trusted.
    A manager that is not in the collected data, such as an account of another domain, is shown
    by its distinguished name with Uncertain set: it may be privileged. The directory omits
    managedBy both when it is not set and when the identity cannot read it (MS-ADTS 3.1.1.4.3),
    so an RODC without a manager may have a hidden one: a caller must say so.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows of Get-MtAnssiAdAceControl for the controller objects.

    .PARAMETER Lookup
    The distinguished name lookup of Get-MtAnssiAdSidByDn.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected.

    .EXAMPLE
    Get-MtAnssiAdRodcControl -Controller $controllers -Row $rows -Lookup $lookup `
        -TrustedSid $trusted

    Returns the rows with the RODC rules applied.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $Lookup,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    $rodc = @($Controller | Where-Object { $_.Type -eq 'ReadOnly' })
    $rodcDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($rodc.Computer.DistinguishedName), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Row) {
        $onRodc = $rodcDn.Contains([string]$entry.DistinguishedName)
        if (-not $onRodc) {
            if ($entry.Control -ne 'WriteRevealGroup') { $entry }
            continue
        }
        if ($entry.Control -eq 'WriteManagedBy') {
            $entry = $entry.PSObject.Copy()
            $entry.Level = 1
        }
        $entry
    }

    foreach ($item in $rodc) {
        $manager = [string]$item.Computer.ManagedBy
        $sid = $manager
        $isKnown = $Lookup.ContainsKey($manager)
        if ($isKnown) { $sid = $Lookup[$manager].Sid }
        if (@(Select-MtAnssiAdUntrustedSid -Sid $sid -TrustedSid $TrustedSid).Count -gt 0) {
            [PSCustomObject]@{
                DistinguishedName = [string]$item.Computer.DistinguishedName
                Name              = [string]$item.Computer.Name
                Sid               = $sid
                Control           = 'ManagedBy'
                Level             = 1
                IsInherited       = $false
                Uncertain         = -not $isKnown
            }
        }
    }
}

function Get-MtAnssiAdRodcKrbtgt {
    <#
    .SYNOPSIS
    Finds the krbtgt accounts of read-only domain controllers and tells whether one is linked.

    .DESCRIPTION
    Each read-only domain controller (RODC) has its own krbtgt account, named krbtgt_ followed by
    a number, and its computer account points to it through msDS-KrbTgtLink. Returns one object
    per user whose sAMAccountName is krbtgt_ followed by digits only (without regard to case),
    with IsOrphan true when no RODC links to it, IsLinkUnread true when it cannot be told because
    the flags of an account that links to it were not read (IsOrphan is then false), and Holder,
    the accounts that link to it without being an RODC. The built-in krbtgt account
    has no suffix and is not returned, nor is any other name such as krbtgt_app.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Link
    The table returned by Get-MtAnssiAdKrbtgtLink.

    .EXAMPLE
    Get-MtAnssiAdRodcKrbtgt -User $adState.Users -Link $links

    Returns the krbtgt_ accounts, each with IsOrphan, IsLinkUnread and Holder.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [Parameter(Mandatory)]
        [hashtable] $Link
    )

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $User) {
        if (([string]$item.SamAccountName) -notmatch '^krbtgt_[0-9]+\z') { continue }

        $state = $Link[[string]$item.DistinguishedName]
        $found.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.SamAccountName
                Enabled           = $item.Enabled
                Created           = $item.Created
                PasswordLastSet   = $item.PasswordLastSet
                IsOrphan          = -not ($state.Rodc -or $state.Unread)
                IsLinkUnread      = [bool]($state.Unread -and -not $state.Rodc)
                Holder            = @($state.Other | Where-Object { $_ })
            })
    }
    return $found.ToArray()
}

function Get-MtAnssiAdRodcNeverRevealGap {
    <#
    .SYNOPSIS
    Finds the groups that the never-reveal list of each read-only domain controller lacks.

    .DESCRIPTION
    The msDS-NeverRevealGroup list of a read-only domain controller (RODC) names the accounts
    whose secrets it must never cache. ANSSI asks that it holds at least Administrators
    (S-1-5-32-544), Server Operators (S-1-5-32-549), Account Operators (S-1-5-32-548), Backup
    Operators (S-1-5-32-551) and the Denied RODC Password Replication Group (domain RID 572).
    Only direct entries count.

    Each required group is found among the collected groups by its SID, and its distinguished
    name is looked for in the list, without regard to case. Returns one object per RODC with
    Name, DistinguishedName, Read (whether the search returned the RODC), Missing (the required
    groups absent from the list) and Unknown (the required groups that were not found among the
    collected groups, so the test cannot tell whether the list holds them).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-NeverRevealGroup.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdRodcNeverRevealGap -Controller $rodcs -Row $rows -Group $groups -DomainSid $sid

    Returns one object per RODC.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $dnBySid = @{}
    foreach ($entry in (Get-MtAnssiAdSidByDn -Group $Group).GetEnumerator()) {
        $dnBySid[$entry.Value.Sid] = $entry.Key
    }
    $required = foreach ($pair in @(
            @('S-1-5-32-544', 'Administrators'), @('S-1-5-32-549', 'Server Operators'),
            @('S-1-5-32-548', 'Account Operators'), @('S-1-5-32-551', 'Backup Operators'),
            @("$DomainSid-572", 'Denied RODC Password Replication Group'))) {
        [pscustomobject]@{ Name = $pair[1]; Dn = $dnBySid[$pair[0]] }
    }
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $listed = @{}
        if ($null -ne $read) {
            foreach ($dn in $read.Attribute['msDS-NeverRevealGroup']) {
                $listed[[string]$dn] = $true
            }
        }
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Read              = $null -ne $read
            Missing           = @($required | Where-Object { $_.Dn -and -not $listed[$_.Dn] } |
                    ForEach-Object { $_.Name })
            Unknown           = @($required | Where-Object { -not $_.Dn } |
                    ForEach-Object { $_.Name })
        }
    }
}

function Get-MtAnssiAdRodcRevealRisk {
    <#
    .SYNOPSIS
    Finds the entries of each RODC reveal list whose RID is lower than 1000.

    .DESCRIPTION
    The msDS-RevealOnDemandGroup list of a read-only domain controller (RODC) names the accounts
    and groups whose secrets it may cache. ANSSI asks that it holds no group whose RID is lower
    than 1000, the range of the built-in, usually privileged, accounts and groups. The Allowed
    RODC Password Replication Group (domain RID 571) is the default entry of the list and is
    accepted; ANSSI-AD-067 checks its members.

    Each entry is resolved with Resolve-MtAnssiAdSid. Returns one object per RODC with Name,
    DistinguishedName, Read (whether the search returned the RODC), Empty (the RODC was returned
    without any entry: Windows puts the Allowed RODC Password Replication Group in the list when
    it installs an RODC, and an empty list cannot be told from an attribute the identity cannot
    read), Risky (the
    entries with a RID below 1000, as 'name (SID)') and Unresolved (the number of entries without
    a SID).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-RevealOnDemandGroup.

    .PARAMETER Lookup
    The lookup returned by Get-MtAnssiAdSidByDn.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdRodcRevealRisk -Controller $rodcs -Row $rows -Lookup $lookup -DomainSid $sid

    Returns one object per RODC.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $Lookup,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $allowedGroup = "$DomainSid-571"
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $entries = @()
        if ($null -ne $read) {
            $entries = @(Resolve-MtAnssiAdSid -Lookup $Lookup `
                    -DistinguishedName $read.Attribute['msDS-RevealOnDemandGroup'])
        }
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Read              = $null -ne $read
            Empty             = $null -ne $read -and $entries.Count -eq 0
            Risky             = @($entries | Where-Object {
                    $null -ne $_.Rid -and $_.Rid -lt 1000 -and $_.Sid -ne $allowedGroup
                } | ForEach-Object { "$($_.Name) ($($_.Sid))" })
            Unresolved        = @($entries | Where-Object { $null -eq $_.Sid }).Count
        }
    }
}

function Get-MtAnssiAdRodcStateReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a check of the RODC password replication lists, or nothing.

    .DESCRIPTION
    The checks of the never-reveal and reveal lists of read-only domain controllers need the
    domain, with its SID, and collections that every domain holds: computers (those of the
    domain controllers), groups and domain controller entries. Returns the reason of
    Get-MtAnssiAdEmptyDataReason or Get-MtAnssiAdMissingDataReason when one is missing or empty,
    a reason when the SID of the domain was not read, and $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Name
    The collections that must hold objects, for example Computers, Groups, DomainControllers.

    .EXAMPLE
    Get-MtAnssiAdRodcStateReason -State $adState -Name 'Computers', 'Groups', 'DomainControllers'

    Returns $null when the check can run.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string[]] $Name
    )

    $reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain'
    if (-not $reason) { $reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $Name }
    if ($reason) { return $reason }

    $domainSid = [string]$State.Domain.DomainSID.Value
    if ($domainSid -notmatch '^S-1-5-21-\d+-\d+-\d+$') {
        return 'The SID of the domain was not read, so the groups of the domain cannot be named.'
    }
    return $null
}

function Get-MtAnssiAdUnseenRodc {
    <#
    .SYNOPSIS
    Lists the domain controllers that may be read-only, but whose account does not tell.

    .DESCRIPTION
    The sites of the Configuration partition hold an entry for each domain controller, which
    names its computer account. Maester reads whether the entry is read-only from that account
    and reports false when it cannot read it. So an entry proves nothing about the type when
    neither Maester nor the pack's own search returned the account, or Maester returned it
    without userAccountControl: the domain controller may be a read-only one (RODC), whatever
    IsReadOnly says. Returns these domain controllers in the form of
    Select-MtAnssiAdUncollectedRodc, with the distinguished name as the name. The entries of
    other domains are left out.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER Known
    The distinguished names of the RODCs that Maester returned and of the accounts that the
    pack's own search returned.

    .EXAMPLE
    Get-MtAnssiAdUnseenRodc -State $adState -Known $known

    Returns the domain controllers that may be read-only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Known
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Known), [System.StringComparer]::OrdinalIgnoreCase)
    $hidden = @(Get-MtAnssiAdUnseenController -State $State `
            -DomainDn ([string]$State.ProtocolEvidence.DefaultNamingContext))
    $unread = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers | Where-Object {
            $null -eq (ConvertTo-MtAnssiAdUserAccountControl `
                    -Value $_.Computer.UserAccountControl)
        } | ForEach-Object { [string]$_.DistinguishedName })
    foreach ($dn in $hidden + $unread) {
        if (-not $seen.Add($dn)) { continue }
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $dn }
        }
    }
}

function Read-MtAnssiAdRodcKrbtgt {
    <#
    .SYNOPSIS
    Returns the RODC krbtgt accounts that Maester or the pack's own search found.

    .DESCRIPTION
    Maester can read with a credential the pack does not have, and the reverse, so neither shows
    every krbtgt_ account alone. Runs one search, as the identity running Maester, for the
    msDS-KrbTgtLink values and for the accounts whose name starts with krbtgt_. The filter names
    no class: an account whose objectClass the identity cannot read would not match one. Adds
    the accounts that Maester did not return to those it did, by distinguished name without
    regard to case, and judges both with Get-MtAnssiAdRodcKrbtgt: only the link of an RODC
    counts.

    Returns Reason, the sentence to skip with when the search fails; Account, the accounts with
    IsOrphan, IsLinkUnread and Holder; Unread, the number of users that Maester returned without
    an account name and that the search did not return as a krbtgt_ account; ReadNote, what the
    pack read and as whom; and SourceNote, the sentences that name the accounts one source
    missed, empty when there is none.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Users category.

    .EXAMPLE
    Read-MtAnssiAdRodcKrbtgt -State $adState

    Returns Reason, Account, Unread, ReadNote and SourceNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); Unread = 0; ReadNote = ''; SourceNote = ''
    }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter '(|(msDS-KrbTgtLink=*)(sAMAccountName=krbtgt_*))' `
                -Attribute 'msDS-KrbTgtLink', 'objectClass', 'sAMAccountName',
                'userAccountControl', 'whenCreated', 'pwdLastSet')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The krbtgt_ accounts and their links' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $links = Get-MtAnssiAdKrbtgtLink -Row $rows
    $maester = @(Get-MtAnssiAdRodcKrbtgt -User $State.Users -Link $links)
    $pack = @(Get-MtAnssiAdRodcKrbtgt -User @(ConvertFrom-MtAnssiAdKrbtgtRow -Row $rows) `
            -Link $links)
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $maesterDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($maester | ForEach-Object { $_.DistinguishedName }), $ignoreCase)
    $packDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($pack | ForEach-Object { $_.DistinguishedName }), $ignoreCase)
    $added = @($pack | Where-Object { -not $maesterDn.Contains($_.DistinguishedName) })
    $missed = @($maester | Where-Object { -not $packDn.Contains([string]$_.DistinguishedName) })

    $result.Account = $maester + $added
    $result.Unread = @($State.Users | Where-Object {
            [string]::IsNullOrEmpty([string]$_.SamAccountName) -and
            -not $packDn.Contains([string]$_.DistinguishedName) }).Count
    $result.SourceNote = Format-MtAnssiAdSourceGap -Kind 'krbtgt_ accounts' `
        -OnlyPack @($added | ForEach-Object { $_.Name }) `
        -OnlyMaester @($missed | ForEach-Object { $_.Name })
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The msDS-KrbTgtLink values and the krbtgt_ accounts'
    return $result
}

function Search-MtAnssiAdRodc {
    <#
    .SYNOPSIS
    Reads attributes of the read-only domain controller accounts with the pack's own search.

    .DESCRIPTION
    Runs one Search-MtAnssiAdLdap under the domain naming context, limited to the computer
    accounts with PARTIAL_SECRETS_ACCOUNT (0x4000000) in userAccountControl or the Read-only
    Domain Controllers primary group (521), and returns their rows. It throws when the search
    throws.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Attribute
    The attributes to read, such as msDS-NeverRevealGroup.

    .EXAMPLE
    Search-MtAnssiAdRodc -Evidence $adState.ProtocolEvidence -Attribute 'msDS-NeverRevealGroup'

    Returns one row per read-only domain controller account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string[]] $Attribute
    )

    $filter = '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=' +
    '67108864)(primaryGroupID=521)))'
    return @(Search-MtAnssiAdLdap -Evidence $Evidence -Filter $filter -Attribute $Attribute)
}

function Select-MtAnssiAdUncollectedRodc {
    <#
    .SYNOPSIS
    Keeps the read-only domain controllers that only the pack's search returned.

    .DESCRIPTION
    The search also returns a computer whose primary group is 521, which an administrator can set
    on a writable domain controller. The type of each row therefore comes from
    Get-MtAnssiAdDomainControllerType, as for the computers Maester collected, and a row it
    types Writable is left out. A row whose flags were not read is kept: it could be a read-only
    domain controller. Returns DistinguishedName and Computer, whose Name is the account name, or
    the distinguished name when the account name was not read.

    .PARAMETER Row
    The rows of Search-MtAnssiAdRodc with sAMAccountName, userAccountControl and primaryGroupID.

    .PARAMETER Known
    The distinguished names of the read-only domain controllers that Maester returned.

    .EXAMPLE
    Select-MtAnssiAdUncollectedRodc -Row $rows -Known $known.DistinguishedName

    Returns the read-only domain controllers to add.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Known
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Known), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Row) {
        $dn = [string]$item.DistinguishedName
        if ($seen.Contains($dn)) { continue }
        $type = Get-MtAnssiAdDomainControllerType -Entry $null -Computer ([pscustomobject]@{
                UserAccountControl = @($item.Attribute['userAccountControl'])[0]
                PrimaryGroupId     = @($item.Attribute['primaryGroupID'])[0]
            })
        if ($type -eq 'Writable') { continue }

        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        if (-not $name) { $name = $dn }
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $name }
        }
    }
}

function Read-MtAnssiAdRodcList {
    <#
    .SYNOPSIS
    Returns the read-only domain controllers that Maester or the pack's own search found.

    .DESCRIPTION
    Maester can read with a credential the pack does not have, and the reverse, so neither
    collection alone shows every read-only domain controller (RODC). Runs
    Get-MtAnssiAdDomainController on the Computers and DomainControllers of the state and keeps
    the ReadOnly ones, then runs Search-MtAnssiAdRodc, as the identity running Maester, and adds
    the RODCs that Maester did not return (Select-MtAnssiAdUncollectedRodc).

    Returns Reason, the sentence to skip with when one of the two collections is missing or empty,
    no domain controller account is found (a domain always has one), or the search fails; Rodc,
    each with DistinguishedName and Computer; Row, the rows of the search; ReadNote, how many
    accounts the search returned and as whom the pack read them; Unseen, the domain
    controllers that may be read-only but whose account does not tell (Get-MtAnssiAdUnseenRodc),
    and the domain controller entries that name no account, in the form of Rodc; and SourceNote,
    the sentences that name these and the RODCs one of the sources missed, empty when there is
    none.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Attribute
    The attribute to read on each RODC, such as msDS-RevealedList.

    .EXAMPLE
    Read-MtAnssiAdRodcList -State $adState -Attribute 'msDS-RevealedList'

    Returns Reason, Rodc, Row, ReadNote, Unseen and SourceNote.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Attribute
    )

    $result = [pscustomobject]@{
        Reason = $null; Rodc = @(); Row = @(); ReadNote = ''; Unseen = @(); SourceNote = ''
    }
    $categories = @('Computers', 'DomainControllers')
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name $categories
    if (-not $result.Reason) {
        $result.Reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $categories
    }
    if ($result.Reason) { return $result }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    if ($controllers.Count -eq 0) {
        $result.Reason = 'No domain controller computer account was found in the collected data.'
        return $result
    }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdRodc -Evidence $State.ProtocolEvidence `
                -Attribute 'sAMAccountName', 'userAccountControl', 'primaryGroupID', $Attribute)
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The read-only domain controllers' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $known = @($controllers | Where-Object { $_.Type -eq 'ReadOnly' })
    $added = @(Select-MtAnssiAdUncollectedRodc -Row $result.Row -Known $known.DistinguishedName)
    $result.Rodc = $known + $added
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject ("The $($result.Row.Count) accounts that the search for read-only domain " +
            'controllers returned')

    $rowDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($result.Row | ForEach-Object { $_.DistinguishedName }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $missed = @($known | Where-Object { -not $rowDn.Contains([string]$_.DistinguishedName) })
    $result.SourceNote = Format-MtAnssiAdSourceGap -Kind 'read-only domain controllers' `
        -OnlyPack @($added | ForEach-Object { $_.Computer.Name }) `
        -OnlyMaester @($missed | ForEach-Object { $_.Computer.Name })
    $result.Unseen = @(Get-MtAnssiAdUnseenRodc -State $State `
            -Known (@($known | ForEach-Object { $_.DistinguishedName }) + @($rowDn)))
    if ($result.Unseen.Count -gt 0) {
        $names = @($result.Unseen | Select-Object -First 10 |
                ForEach-Object { Get-MtSafeMarkdown $_.DistinguishedName })
        $result.SourceNote = ("$($result.SourceNote) The sites show " +
            "$($result.Unseen.Count) domain controllers whose account was not returned, or " +
            "only without its flags, and that may be read-only: $($names -join '; ').").Trim()
    }
    $gap = Format-MtAnssiAdControllerGap -DomainController $State.DomainControllers
    $result.SourceNote = "$($result.SourceNote) $gap".Trim()
    $result.Unseen += @(Select-MtAnssiAdUnlinkedController `
            -DomainController $State.DomainControllers)
    return $result
}

function Select-MtAnssiAdRodcRevealedAccount {
    <#
    .SYNOPSIS
    Finds the privileged accounts whose secrets read-only domain controllers have cached.

    .DESCRIPTION
    The msDS-RevealedList attribute of a read-only domain controller (RODC) lists the accounts
    whose current secrets it holds, one DN-with-string value per secret attribute. Active
    Directory builds it from msDS-RevealedUsers, which keeps every secret ever sent, and leaves
    out those changed since (MS-ADTS 3.1.1.4.5.34). Joins each RODC to the row the pack read for
    it, by distinguished name without regard to case, and returns Finding (the privileged accounts
    revealed on at least one RODC, each with a Rodc property: the names of those RODCs) and
    Unassessed (the number of RODCs the read did not return, returned without msDS-RevealedList,
    or returned with a value of an unknown form: an RODC normally holds the secrets of its own
    account and of its krbtgt account, so no value points to an attribute the identity cannot
    read).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-RevealedList.

    .PARAMETER Account
    The privileged accounts of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Select-MtAnssiAdRodcRevealedAccount -Controller $rodcs -Row $rows -Account $accounts

    Returns Finding and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $revealedOn = @{}
    $unassessed = 0
    foreach ($rodc in $Controller) {
        $read = $rowByDn[[string]$rodc.DistinguishedName]
        $values = @($read.Attribute.'msDS-RevealedList' | Where-Object { $_ })
        if (-not (Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values `
                    -Rodc ([string]$rodc.Computer.Name))) { $unassessed++ }
    }

    $finding = foreach ($item in $Account) {
        $names = $revealedOn[[string]$item.DistinguishedName]
        if ($null -eq $names) { continue }
        $item | Select-Object -Property * |
            Add-Member -NotePropertyName Rodc -NotePropertyValue ([string[]]@($names)) -PassThru
    }
    return [pscustomobject]@{ Finding = @($finding); Unassessed = $unassessed }
}
