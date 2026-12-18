function Get-MtAnssiAdSidRisk {
    <#
    .SYNOPSIS
    Tells whether a SID has no place in a SID history.

    .DESCRIPTION
    A SID history is filled by a domain migration with the SIDs of the migrated accounts and
    groups. Two kinds of SID are never legitimate there:

    - WellKnown: a SID outside the domain SIDs of the form S-1-5-21-a-b-c-rid, for example Everyone
      (S-1-1-0), SYSTEM (S-1-5-18) or the built-in Administrators group (S-1-5-32-544). Well-known
      SIDs are the same in every domain and cannot be migrated.
    - PrivilegedDomain: a domain SID whose relative identifier is below 1000, the range of the
      accounts and groups that Windows creates itself: Administrator (500), krbtgt (502), Domain
      Admins (512), Schema Admins (518), Enterprise Admins (519) and the others.

    Returns null for the SID of an ordinary account or group (a relative identifier of 1000 or
    more), for a domain SID without a relative identifier and for text that is not a SID.

    .PARAMETER Sid
    The SID in its string form, for example S-1-5-21-1-2-3-512.

    .EXAMPLE
    Get-MtAnssiAdSidRisk -Sid 'S-1-5-21-1-2-3-519'

    Returns PrivilegedDomain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Sid
    )

    $domainRelativePrefix = '^S-1-5-21(-\d+){3}'
    $privilegedRidLimit = 1000

    if ($Sid -match "$domainRelativePrefix-(\d+)$") {
        if ([long]$Matches[2] -lt $privilegedRidLimit) { return 'PrivilegedDomain' }
        return $null
    }
    if ($Sid -match '^S-1-5-21(-\d+)*$') { return $null }
    if ($Sid -match '^S-1-\d+(-\d+)*$') { return 'WellKnown' }

    return $null
}

function Get-MtAnssiAdDangerousSidHistory {
    <#
    .SYNOPSIS
    Finds the SID history values that are well-known or privileged SIDs.

    .DESCRIPTION
    Checks every SID of every object with Get-MtAnssiAdSidRisk and returns one object for each SID
    that is not the SID of an ordinary migrated account or group. A SID that Get-MtAnssiAdSidRisk
    finds ordinary, but that is the SID of a privileged account or group of the domain (the SIDs in
    PrivilegedSid), has the risk PrivilegedList.

    .PARAMETER Object
    The objects with a SID history, as returned by Get-MtAnssiAdSidHistoryObject.

    .PARAMETER PrivilegedSid
    The SIDs of the privileged accounts and groups of the domain (Get-MtAnssiAdPrivilegedSid).

    .EXAMPLE
    Get-MtAnssiAdDangerousSidHistory -Object $objects

    Returns one object with Type, Name, DistinguishedName, Sid, Risk and LastLogonDate for each
    dangerous SID.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowEmptyCollection()]
        [string[]] $PrivilegedSid = @()
    )

    $privileged = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$PrivilegedSid, [System.StringComparer]::OrdinalIgnoreCase)

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Object) {
        foreach ($sid in $item.SidHistory) {
            $risk = Get-MtAnssiAdSidRisk -Sid $sid
            if ($null -eq $risk -and $privileged.Contains([string]$sid)) {
                $risk = 'PrivilegedList'
            }
            if ($null -eq $risk) { continue }

            $found.Add([PSCustomObject]@{
                    Type              = $item.Type
                    Name              = $item.Name
                    DistinguishedName = $item.DistinguishedName
                    Sid               = $sid
                    Risk              = $risk
                    LastLogonDate     = $item.LastLogonDate
                })
        }
    }

    return $found.ToArray()
}

function Get-MtAnssiAdDelegationAllowedSid {
    <#
    .SYNOPSIS
    Returns the effective allowed trustee SIDs from the ordered entries of a DACL.

    .DESCRIPTION
    Walks the non-inherit-only entries of a security descriptor DACL in order. Tracks earlier
    Deny entries and excludes any Allow entry whose trustee and access mask are cancelled by an
    earlier Deny entry (Get-MtAnssiAdCancellingDeny). Returns Sid (each effective allowed SID
    once, first-seen order) and Unsettled. An Allow entry is unsettled, and not listed in Sid,
    when an earlier Deny entry covering the control-access right names a trustee outside the
    deny scope Get-MtAnssiAdCancellingDeny considers (the trustee itself and Everyone and
    Authenticated Users where they hold): such a Deny may name a group the trustee belongs to,
    whose SID an access check compares from the requester's token (Microsoft, "How AccessCheck
    Works"), and this helper has no membership data to settle it.

    .PARAMETER Ace
    The DACL entries returned by Get-MtAnssiAdSecurityDescriptorAce.

    .EXAMPLE
    Get-MtAnssiAdDelegationAllowedSid -Ace $aces

    Returns the effective allowed SIDs and whether any Allow entry could not be settled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    $deny = [System.Collections.Generic.List[object]]::new()
    $sids = [System.Collections.Generic.List[string]]::new()
    $unsettled = $false

    foreach ($entry in @($Ace | Where-Object { -not $_.InheritOnly })) {
        if ($entry.Type -eq 'Deny') {
            $deny.Add($entry)
            continue
        }
        if ($entry.Type -ne 'Allow' -or -not $entry.Sid -or
            ($entry.Mask -band 0x10000100) -eq 0 -or $entry.ObjectType) { continue }
        if (Get-MtAnssiAdCancellingDeny -Ace $entry -Deny $deny -Bit 0x100) { continue }
        $scope = @(Get-MtAnssiAdDenyScope -Sid $entry.Sid)
        $maybeGroupDeny = @($deny | Where-Object {
                ($_.Mask -band 0x100) -eq 0x100 -and -not $_.ObjectType -and
                $_.Sid -notin $scope })
        if ($maybeGroupDeny.Count -gt 0) {
            $unsettled = $true
            continue
        }
        $sids.Add([string]$entry.Sid)
    }
    return [pscustomobject]@{
        Sid       = [string[]]@($sids | Select-Object -Unique)
        Unsettled = $unsettled
    }
}

function Get-MtAnssiAdDomainSid {
    <#
    .SYNOPSIS
    Returns the SID of the domain from the domain object that Maester collected.

    .DESCRIPTION
    The SIDs of the groups that Windows creates in every domain, such as the Allowed RODC
    Password Replication Group (RID 571), are the domain SID followed by a fixed RID. Their names
    are translated in localized installations, so the checks find them by SID.

    Maester returns the domain SID as a SecurityIdentifier on Windows, as an object with a Value
    property elsewhere, and as the raw bytes when it could not decode them. Each form is read
    (ConvertFrom-MtAnssiAdSidValue).

    Returns the SID as text, such as S-1-5-21-1-2-3, or $null when there is no domain or its SID
    is missing or is not a domain SID (S-1-5-21 followed by three numbers).

    .PARAMETER Domain
    The Domain property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    $domainSid = Get-MtAnssiAdDomainSid -Domain $adState.Domain

    Returns S-1-5-21-3623811015-3361044348-30300820 for that domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Domain
    )

    $text = [string](ConvertFrom-MtAnssiAdSidValue -Value $Domain.DomainSID)

    if ($text -cmatch '^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}$') { return $text }
    Write-Verbose "The domain SID '$text' is not a domain SID."
    return $null
}

function Get-MtAnssiAdEntraKerberosSid {
    <#
    .SYNOPSIS
    Reads the SID of the Microsoft Entra Kerberos server account from its connection point.

    .DESCRIPTION
    Searches below CN=System of the domain for the serviceConnectionPoint that Microsoft documents
    for the Entra Kerberos server objects, and accepts only the object at the documented
    distinguished name. Only an administrator can write to it (the default security descriptor of
    the class gives full control to Domain Admins, Creator Owner and System, and read access to
    Authenticated Users), but anyone with the right to create children in CN=AzureAD can.

    Returns Status and Sid. Status is Found (Sid is the account's SID), NotRecognized (no such
    object, or its keywords do not give one SID of the domain: the domain has no usable
    connection point) or Failed (the search threw; Reason holds the message).

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER DomainSid
    The SID of the scanned domain.

    .EXAMPLE
    Get-MtAnssiAdEntraKerberosSid -Evidence $evidence -DomainDn 'DC=contoso,DC=com' `
        -DomainSid 'S-1-5-21-1-2-3'

    Returns Status Found and the SID of the AzureADKerberos account.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()]
        [string] $DomainDn,

        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()]
        [string] $DomainSid
    )

    if (-not $DomainSid) {
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null; Reason = 'the SID of the domain was not read'
        }
    }
    if (-not $DomainDn) {
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null
            Reason = 'the distinguished name of the domain was not read'
        }
    }

    $guid = '900274c4-b7d2-43c8-90ee-00a9f650e335'
    $point = "CN=$guid,CN=AzureAD,CN=System,$DomainDn"
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase "CN=System,$DomainDn" `
                -Filter "(&(objectClass=serviceConnectionPoint)(name=$guid))" `
                -Attribute 'keywords')
    } catch {
        $message = ($_.Exception.Message -replace '\s+', ' ').Trim()
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null
            Reason = "the search for its connection point failed: $message"
        }
    }

    $mine = @($rows | Where-Object { [string]$_.DistinguishedName -ieq $point })
    $sid = $null
    if ($mine.Count -eq 1 -and $mine[0].Attribute.ContainsKey('keywords')) {
        $sid = ConvertFrom-MtAnssiAdEntraKerberosKeyword -DomainSid $DomainSid `
            -Keyword @($mine[0].Attribute['keywords'])
    }
    if (-not $sid) {
        return [pscustomobject]@{ Status = 'NotRecognized'; Sid = $null; Reason = '' }
    }
    return [pscustomobject]@{ Status = 'Found'; Sid = $sid; Reason = '' }
}

function Get-MtAnssiAdParentTrustSid {
    <#
    .SYNOPSIS
    Returns the SID of a forest's root domain from the trust that a child domain has for it.

    .DESCRIPTION
    Every child domain has a trust object for its parent, inside the forest (WITHIN_FOREST,
    0x20), with the parent's SID in securityIdentifier. Returns the SID of the first such trust
    whose partner is the given forest root domain, or $null when there is none, for example in a
    grandchild domain, whose parent is not the root. Names are compared without regard to case.
    The SID is read in any form Maester gives (ConvertFrom-MtAnssiAdSidValue); one that is not a
    domain SID (S-1-5-21 followed by three numbers) is not used.

    .PARAMETER Trust
    The collected trust objects, with TrustPartner, TrustAttributes and Sid.

    .PARAMETER Forest
    The DNS name of the forest root domain.

    .EXAMPLE
    Get-MtAnssiAdParentTrustSid -Trust $adState.Trusts -Forest 'root.local'

    Returns the SID of root.local, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Trust,

        [Parameter(Mandatory)]
        [string] $Forest
    )

    foreach ($item in $Trust) {
        $inForest = (($item.TrustAttributes -as [int]) -band 0x20) -ne 0
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $item.Sid
        $isDomainSid = $sid -match '^S-1-5-21-\d+-\d+-\d+$'
        if ($inForest -and $isDomainSid -and [string]$item.TrustPartner -eq $Forest) { return $sid }
    }
    return $null
}

function Get-MtAnssiAdForestRootSid {
    <#
    .SYNOPSIS
    Returns the SID of the forest root domain from the collected state.

    .DESCRIPTION
    A domain controller holds the naming context of its own domain only, so a test that runs from a
    child domain cannot read the forest root domain object. When the domain is the forest root, its
    own SID is returned. Otherwise the SID is taken from the trust object that every child domain
    has for its parent: a trust inside the forest (WITHIN_FOREST, 0x20) whose partner is the forest
    root, whose securityIdentifier is the SID of that domain. Throws when no such trust exists, for
    example in a grandchild domain, or when the trusts were not returned ($null), because then
    the SID is unknown and a caller must not judge with a partial trusted set. A caller that
    judges objects of the whole forest adds the advice to run against the forest root domain;
    for a check of the domain's own objects that advice would be wrong. Domain names are
    compared without regard to case.

    .PARAMETER Domain
    The collected Domain object, with DnsRoot, Forest and DomainSID.

    .PARAMETER Trust
    The collected trust objects, with TrustPartner, TrustAttributes and Sid.

    .EXAMPLE
    Get-MtAnssiAdForestRootSid -Domain $adState.Domain -Trust $adState.Trusts

    Returns the SID of the forest root domain, for example S-1-5-21-1-2-3.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Domain,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Trust
    )

    $forest = [string]$Domain.Forest
    $dnsRoot = [string]$Domain.DnsRoot
    if (-not $forest -or -not $dnsRoot) {
        throw 'The forest root domain is unknown: the collected domain has no DNS name or forest.'
    }

    if ($dnsRoot -eq $forest) {
        $own = Get-MtAnssiAdDomainSid -Domain $Domain
        if (-not $own) { throw "The SID of the forest root domain '$forest' was not collected." }
        return $own
    }

    if ($null -eq $Trust) {
        throw "The SID of the forest root domain '$forest' is not known: the trusts were not " +
        'returned by the domain controller.'
    }
    $parent = Get-MtAnssiAdParentTrustSid -Trust $Trust -Forest $forest
    if (-not $parent) {
        throw "The SID of the forest root domain '$forest' was not found among the trusts of " +
        "'$dnsRoot'."
    }
    return $parent
}

function Get-MtAnssiAdSidAt {
    <#
    .SYNOPSIS
    Reads the binary SID that starts at a position in a security descriptor or an entry.

    .DESCRIPTION
    A binary SID (MS-DTYP 2.4.2.2) holds the revision, the number of sub-authorities, the
    6-byte identifier authority and 4 bytes per sub-authority. Takes those bytes from the
    position given and decodes them with ConvertFrom-MtAnssiAdSidByte, which works on every
    platform. Bytes after the SID are not read.

    Throws when the SID does not fit in the bytes, or when the bytes are not a SID (another
    revision, more than 15 sub-authorities): a caller never takes a wrong owner or trustee.

    .PARAMETER Bytes
    The bytes that hold the SID, such as a whole security descriptor.

    .PARAMETER Offset
    The position of the first byte of the SID.

    .EXAMPLE
    Get-MtAnssiAdSidAt -Bytes $descriptor -Offset $ownerOffset

    Returns, for example, S-1-5-21-1-2-3-512.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [long] $Offset
    )

    $tooShort = "The SID at position $Offset does not fit in $($Bytes.Length) bytes."
    if ($Offset -lt 0 -or $Offset + 8 -gt $Bytes.Length) { throw $tooShort }
    $end = $Offset + 8 + 4 * [long]$Bytes[$Offset + 1]
    if ($end -gt $Bytes.Length) { throw $tooShort }

    $sid = ConvertFrom-MtAnssiAdSidByte -Byte ([byte[]]$Bytes[$Offset..($end - 1)])
    if (-not $sid) { throw "The bytes at position $Offset are not a SID." }
    return $sid
}

function Get-MtAnssiAdSidByDn {
    <#
    .SYNOPSIS
    Builds a lookup from distinguished name to SID and name for the collected objects.

    .DESCRIPTION
    Goes once through the collected users, computers and groups and returns a hashtable keyed
    by distinguished name. Each value holds the Sid (as text) and the Name of the object.
    Hashtable keys ignore case, like distinguished names. Objects without a SID are left out.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .EXAMPLE
    $lookup = Get-MtAnssiAdSidByDn -User $users -Computer $computers -Group $groups

    Returns the lookup to pass to Resolve-MtAnssiAdSid.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [object[]] $User,

        [AllowNull()]
        [object[]] $Computer,

        [AllowNull()]
        [object[]] $Group
    )

    $lookup = @{}
    foreach ($list in @(, $User) + @(, $Computer) + @(, $Group)) {
        foreach ($item in $list) {
            $sid = [string]$item.Sid.Value
            if ($sid -and $item.DistinguishedName) {
                $entry = @{ Sid = $sid; Name = [string]$item.Name }
                $lookup[[string]$item.DistinguishedName] = $entry
            }
        }
    }

    return $lookup
}

function Get-MtAnssiAdSidHistoryObject {
    <#
    .SYNOPSIS
    Finds the users, computers and groups that have a SID history.

    .DESCRIPTION
    Returns one object for each user, computer or group whose sIDHistory attribute holds at least
    one value. The values are converted to SID strings, whether the collector returned text, a
    SecurityIdentifier or, outside Windows, an object with a Value property. A null or blank entry
    is not a SID and is left out.

    Disabled accounts are returned too: the attribute is a leftover of a migration whatever the
    state of the account.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .EXAMPLE
    Get-MtAnssiAdSidHistoryObject -User $users -Computer $computers -Group $groups

    Returns one object with Type, Name, DistinguishedName, SidHistory and LastLogonDate for each
    object found.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Group
    )

    # The leading commas keep each pair an array instead of letting the outer array flatten it.
    $sources = @(
        , @('User', $User)
        , @('Computer', $Computer)
        , @('Group', $Group)
    )

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($source in $sources) {
        foreach ($item in $source[1]) {
            $values = foreach ($sid in $item.SidHistory) {
                $text = [string]$sid
                if ($null -ne $sid -and $null -ne $sid.PSObject.Properties['Value']) {
                    $text = [string]$sid.Value
                }
                if (-not [string]::IsNullOrWhiteSpace($text)) { $text }
            }
            if (@($values).Count -eq 0) { continue }

            $found.Add([PSCustomObject]@{
                    Type              = $source[0]
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    SidHistory        = @($values)
                    LastLogonDate     = $item.LastLogonDate
                })
        }
    }

    Write-Verbose "Objects with a SID history: $($found.Count)"
    return $found.ToArray()
}

function Get-MtAnssiAdSidHistoryUnreadReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a SID history test when a SID history could not be read, or nothing.

    .DESCRIPTION
    The collector returns the sIDHistory attribute of every user, computer and group as a list,
    empty when the attribute has no value. A null SidHistory, or a null object, means the value was
    not returned. A value can be assessed when it is a domain SID S-1-5-21-a-b-c-rid or a SID that
    does not start with S-1-5-21, the forms Get-MtAnssiAdSidRisk classifies. Any other value cannot:
    text that is not a SID (for example bytes the collector could not decode), or a SID that starts
    with S-1-5-21 without having a relative identifier after three domain values. In both
    cases a SID history test cannot tell that the object is clean: it skips with the reason this
    function returns instead of passing, and adds the reason to a failure.

    .PARAMETER Object
    Every user, computer and group that was collected.

    .PARAMETER Found
    The objects with a SID history, as returned by Get-MtAnssiAdSidHistoryObject.

    .EXAMPLE
    Get-MtAnssiAdSidHistoryUnreadReason -Object $all -Found $objects

    Returns $null when every SID history was read and assessed, otherwise one sentence with the
    number of objects whose SID history was not returned and one with the number of values that
    could not be assessed, each only when the number is not zero.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Found
    )

    # The forms Get-MtAnssiAdSidRisk can classify: a domain SID with a relative identifier, or a
    # SID outside S-1-5-21.
    $assessable = '^S-1-5-21(-\d+){3}-\d+$|^S-1-(?!5-21(-|$))\d+(-\d+)*$'
    $notReturned = 0
    foreach ($item in $Object) {
        if ($null -eq $item.SidHistory) { $notReturned++ }
    }
    $notAssessed = 0
    foreach ($item in $Found) {
        $notAssessed += @(@($item.SidHistory) -notmatch $assessable).Count
    }
    Write-Verbose "SID history not returned: $notReturned, values not assessed: $notAssessed"

    $reasons = @()
    if ($notReturned -gt 0) {
        $reasons += "The SID history of $notReturned user, computer or group object(s) was not " +
            'returned by the domain controller.'
    }
    if ($notAssessed -gt 0) {
        $reasons += "$notAssessed SID history value(s) could not be assessed: they are not SIDs, " +
            'or they start with S-1-5-21 without being a domain SID with a relative identifier.'
    }
    if ($reasons.Count -eq 0) {
        return $null
    }

    return $reasons -join ' '
}

function Get-MtAnssiAdTrustedSid {
    <#
    .SYNOPSIS
    Builds the set of SIDs whose rights on sensitive objects are expected.

    .DESCRIPTION
    Returns a case-insensitive set with:

    - the privileged groups of ANSSI (Get-MtAnssiAdPrivilegedGroupSid), and the accounts and
      groups in them, reached without passing through a group of ordinary accounts
      (Get-MtAnssiAdTrustedReach);
    - the principals to which Windows grants rights by default: Local System (S-1-5-18),
      Enterprise Domain Controllers (S-1-5-9), Principal Self (S-1-5-10), Administrators
      (S-1-5-32-544), and Domain Admins (512), Domain Controllers (516), Key Admins (526) and
      Enterprise Key Admins (527, which adprep also wrote with the SID of a child domain) of the
      domain;
    - Enterprise Read-only Domain Controllers (498), Domain Admins, Domain Controllers, Schema
      Admins (518), Enterprise Admins (519) and Enterprise Key Admins of the forest root
      domain, when its SID is known. These groups of another forest are never trusted.

    Read-only Domain Controllers (521) is not in the set: ANSSI does not name it among the
    privileged groups and Windows grants it no dangerous right by default.

    A SID that stands for ordinary accounts (Test-MtAnssiAdBroadSid) is never in the set.

    .PARAMETER Reach
    The result of Get-MtAnssiAdTrustedReach.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    Get-MtAnssiAdTrustedSid -Reach $reach -DomainSid $sid -ForestRootSid $rootSid

    Returns the trusted SIDs.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]], [object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Reach,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $trusted = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('S-1-5-18', 'S-1-5-9', 'S-1-5-10', 'S-1-5-32-544'),
        [System.StringComparer]::OrdinalIgnoreCase)
    $trusted.UnionWith([string[]]@(Get-MtAnssiAdPrivilegedGroupSid -DomainSid $DomainSid))
    $trusted.UnionWith([string[]]@($Reach.Sid))
    if ($ForestRootSid) {
        foreach ($rid in 498, 512, 516, 518, 519, 527) {
            $null = $trusted.Add("$ForestRootSid-$rid")
        }
    }
    return , $trusted
}

function Read-MtAnssiAdOutsideMemberSid {
    <#
    .SYNOPSIS
    Reads the SIDs of the members that a group has from other domains of the forest.

    .DESCRIPTION
    A search finds the members held in the domain only, so Get-MtAnssiAdGroupMember gives no SID
    for the others. Reads the member attribute of the group again with extended names, which hold
    the SID (Search-MtAnssiAdDnReference). Does not search when the group has no such member.

    Returns Sid, the SIDs read; UnreadCount, the number of these members without one; and Note, a
    markdown-safe sentence when there are any, empty otherwise. When the search fails, all of
    them count as not read and Note gives the error.

    .PARAMETER Group
    The group, as Get-MtAnssiAdGroupMember returns it.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdOutsideMemberSid -Group $read.Group -Evidence $adState.ProtocolEvidence

    Returns the SID of Enterprise Admins of the forest root, for example.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Group,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $result = [pscustomobject]@{ Sid = @(); UnreadCount = 0; Note = '' }
    $outside = @($Group.Member | Where-Object { -not $_.IsInDomain })
    if ($outside.Count -eq 0) { return $result }

    $sidByDn = @{}
    $cause = ''
    try {
        $rows = Search-MtAnssiAdDnReference -Evidence $Evidence -Scope Base `
            -SearchBase $Group.DistinguishedName -Filter '(objectClass=*)' -Attribute 'member'
        foreach ($item in $rows.Reference) { $sidByDn[$item.DistinguishedName] = $item.Sid }
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $cause = ": $(Get-MtSafeMarkdown $message)"
    }
    $result.Sid = @($outside | ForEach-Object { $sidByDn[$_.DistinguishedName] } |
            Where-Object { $_ })
    $result.UnreadCount = $outside.Count - $result.Sid.Count
    if ($result.UnreadCount -gt 0) {
        $result.Note = "The group has members of other domains, and for $($result.UnreadCount) " +
        "of them the SID was not read$cause. "
    }
    return $result
}

function Read-MtAnssiAdRootPartitionSid {
    <#
    .SYNOPSIS
    Reads the SID of the forest root domain from its cross-reference object.

    .DESCRIPTION
    The Partitions container of the configuration partition holds a crossRef object for each
    domain of the forest, whose nCName refers to the domain. Looks for the one of the root domain,
    which the RootDSE names, and returns the SID that the domain controller gives with the
    reference. Throws when it gives none, or the search fails.

    .PARAMETER RootDse
    The RootDSE property of the state returned by Get-MtADDomainState.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdRootPartitionSid -RootDse $adState.RootDSE -Evidence $adState.ProtocolEvidence

    Returns the SID of the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $RootDse,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence
    )

    $root = [string]$RootDse.RootDomainNamingContext
    $configuration = [string]$RootDse.ConfigurationNamingContext
    if (-not $root -or -not $configuration) {
        throw 'The RootDSE does not name the root domain and the configuration partition.'
    }
    $rows = @(Search-MtAnssiAdDnReference -Evidence $Evidence -Scope OneLevel -Attribute 'nCName' `
            -SearchBase "CN=Partitions,$configuration" `
            -Filter "(nCName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $root))")
    foreach ($domain in $rows.Reference) {
        $isDomainSid = $domain.Sid -match '^S-1-5-21-\d+-\d+-\d+$'
        if ($isDomainSid -and $domain.DistinguishedName -eq $root) { return $domain.Sid }
    }
    throw "No SID came with the cross-reference of '$root'."
}

function Resolve-MtAnssiAdSid {
    <#
    .SYNOPSIS
    Finds the SID and name behind each distinguished name of a list.

    .DESCRIPTION
    Looks each distinguished name up in a lookup built by Get-MtAnssiAdSidByDn. A foreign
    security principal (CN=<SID>,CN=ForeignSecurityPrincipals,...) carries its SID in its name
    and is resolved without the lookup. A name found in neither way gets no SID: it is outside
    the collected data, for example in another domain.

    Each result also carries the RID, the last number of the SID.

    .PARAMETER DistinguishedName
    The distinguished names to resolve.

    .PARAMETER Lookup
    The lookup returned by Get-MtAnssiAdSidByDn.

    .EXAMPLE
    Resolve-MtAnssiAdSid -DistinguishedName $rodc.RevealOnDemandGroup -Lookup $lookup

    Returns one object per name with DistinguishedName, Name, Sid and Rid.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [hashtable] $Lookup
    )

    $resolved = [System.Collections.Generic.List[object]]::new()
    foreach ($dn in $DistinguishedName) {
        $sid = $null
        $name = $dn
        $entry = $Lookup[$dn]
        if ($null -ne $entry) {
            $sid = $entry.Sid
            $name = $entry.Name
        } elseif ($dn -imatch '^CN=(S-1-[0-9-]+),CN=ForeignSecurityPrincipals,') {
            $sid = $Matches[1]
            $name = $sid
        }

        $rid = $null
        if ($sid) {
            $rid = [long]($sid -split '-')[-1]
        }
        $resolved.Add([PSCustomObject]@{
                DistinguishedName = $dn
                Name              = $name
                Sid               = $sid
                Rid               = $rid
            })
    }

    return $resolved.ToArray()
}

function Select-MtAnssiAdUntrustedSid {
    <#
    .SYNOPSIS
    Returns the SIDs that are not trusted for the ANSSI permission checks.

    .DESCRIPTION
    A SID is trusted only when it is in TrustedSid. The forest-wide groups (RID 498, 518, 519 and
    527) are not recognised by their RID alone: the same groups of another forest, for example
    across a trust, control nothing here by right. TrustedSid must hold them with the SID of the
    forest root domain (Get-MtAnssiAdForestRootSid), and 527 with the SID of the domain too,
    since adprep also wrote a domain-relative 527 entry in child domains (Microsoft Learn,
    domain-wide updates of Windows Server 2016). Empty values are dropped.

    .PARAMETER Sid
    The SIDs to check.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected.

    .EXAMPLE
    Select-MtAnssiAdUntrustedSid -Sid @('S-1-5-18', 'S-1-5-21-1-2-3-1105') -TrustedSid $trusted

    Returns S-1-5-21-1-2-3-1105 when only S-1-5-18 is in the trusted set.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $Sid,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    foreach ($value in $Sid) {
        if ($value -and -not $TrustedSid.Contains($value)) { $value }
    }
}

function Test-MtAnssiAdBroadSid {
    <#
    .SYNOPSIS
    Tells whether a SID stands for ordinary accounts in general, never for an administrator.

    .DESCRIPTION
    Returns $true for Everyone, Anonymous Logon, Authenticated Users, Network, Interactive, the
    built-in Users, Guests and Pre-Windows 2000 Compatible Access groups, and for the Guest
    account (501), Domain Users (513), Domain Guests (514) and Domain Computers (515) of any
    domain. A dangerous right of one of these is a finding even when the list of privileged
    accounts is incomplete.

    .PARAMETER Sid
    The SID to test.

    .EXAMPLE
    Test-MtAnssiAdBroadSid -Sid 'S-1-5-11'

    Returns $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sid
    )

    return $Sid -in @('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-2', 'S-1-5-4', 'S-1-5-32-545',
        'S-1-5-32-546', 'S-1-5-32-554') -or $Sid -match '^S-1-5-21-\d+-\d+-\d+-(501|513|514|515)$'
}
