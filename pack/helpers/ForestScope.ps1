function Get-MtAnssiAdApplicationPartition {
    <#
    .SYNOPSIS
    Lists the application partitions of the forest from its crossRef objects.

    .DESCRIPTION
    Follows Microsoft's "Enumerating Application Directory Partitions in a Forest": a crossRef
    whose systemFlags has FLAG_CR_NTDS_NC (1) and not FLAG_CR_NTDS_DOMAIN (2) stands for an
    application partition, or for the configuration or schema partition, which are left out by
    their nCName. A crossRef whose Enabled attribute is FALSE is left out too: it is not in use.

    Returns the nCNames in Name, those of the application partitions, and Untyped, those of the
    crossRefs returned without a numeric systemFlags, whose type is unknown: it can be unset on a
    crossRef that an administrator added for a partition outside the forest (Microsoft,
    "Referrals"). Unread holds the distinguished names of the crossRefs returned without their
    nCName, a mandatory attribute that the identity then cannot read.

    .PARAMETER CrossRef
    The crossRef objects as Search-MtAnssiAdLdap returns them, with nCName, systemFlags
    and Enabled.

    .PARAMETER Exclude
    The naming contexts to leave out: configuration, schema, the domain and the forest root.

    .EXAMPLE
    Get-MtAnssiAdApplicationPartition -CrossRef $rows -Exclude $knownNc

    Returns, for example, DC=ForestDnsZones,DC=contoso,DC=com in Name.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $CrossRef,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Exclude
    )

    $partition = [System.Collections.Generic.List[string]]::new()
    $untyped = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $CrossRef) {
        if ([string]@($row.Attribute['Enabled'])[0] -eq 'FALSE') { continue }
        $name = [string]@($row.Attribute['nCName'])[0]
        $flag = [string]@($row.Attribute['systemFlags'])[0]
        if (-not $name) { $unread.Add([string]$row.DistinguishedName) }
        if (-not $name -or $Exclude -contains $name) { continue }
        if ($flag -notmatch '^-?\d+$') {
            $untyped.Add($name)
        } elseif (([long]$flag -band 3) -eq 1) {
            $partition.Add($name)
        }
    }
    return [pscustomobject]@{
        Name = $partition.ToArray(); Untyped = $untyped.ToArray(); Unread = $unread.ToArray()
    }
}

function Test-MtAnssiAdChildDomain {
    <#
    .SYNOPSIS
    Tells whether the domain is known not to be the root of its forest.

    .DESCRIPTION
    The root domain gives its name to the forest. Returns $false for it, and also when the name of
    the domain or of the forest was not read. Names are compared without regard to case.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Test-MtAnssiAdChildDomain -Domain $adState.Domain

    Returns $true for child.contoso.com in the forest contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Domain
    )

    return [bool]($Domain.Forest -and $Domain.DnsRoot -and $Domain.Forest -ne $Domain.DnsRoot)
}

function Get-MtAnssiAdForestRoot {
    <#
    .SYNOPSIS
    Finds the SID of the forest root domain from any domain of the forest.

    .DESCRIPTION
    Takes the SID of Get-MtAnssiAdForestRootSid: that of the domain itself, or of the trust with
    the root. When there is no such trust, as in a domain two levels below the root, or the
    trusts were not collected, it reads the cross-reference of the root domain in the
    configuration partition, of which every domain controller has a copy. Its nCName refers to the
    root domain, and the search returns the SID with it (Search-MtAnssiAdDnReference).

    Returns Sid and Reason, why the SID is not known, on one line and not escaped. One of the two
    is empty.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain category; Trusts is optional.

    .EXAMPLE
    (Get-MtAnssiAdForestRoot -State $adState).Sid

    Returns the SID of the forest root domain, for example S-1-5-21-1-2-3.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $result = [pscustomobject]@{ Sid = ''; Reason = '' }
    try {
        $result.Sid = Get-MtAnssiAdForestRootSid -Domain $State.Domain -Trust $State.Trusts
        return $result
    } catch {
        $result.Reason = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
    }
    if (-not (Test-MtAnssiAdChildDomain -Domain $State.Domain)) { return $result }

    try {
        $result.Sid = Read-MtAnssiAdRootPartitionSid -RootDse $State.RootDSE `
            -Evidence $State.ProtocolEvidence
        $result.Reason = ''
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $result.Reason = "$($result.Reason) The cross-reference of the root did not give it " +
        "either: $message"
    }
    return $result
}

function Get-MtAnssiAdForestRootReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a test that needs the forest root domain, or nothing.

    .DESCRIPTION
    Some objects exist only in the forest root domain, such as the trusts with other forests. A
    test that reads them in another domain of the forest finds none and would pass although it
    checked nothing, so it asks this function first and skips with the reason it returns.

    The domain is the forest root when its DNS name is the name of the forest. When either name was
    not read, the function cannot tell, and returns a reason as well.

    .PARAMETER Domain
    The Domain object returned by Get-MtADDomainState, with its DnsRoot and Forest names.

    .EXAMPLE
    Get-MtAnssiAdForestRootReason -Domain $adState.Domain

    Returns $null in the forest root domain, otherwise a sentence that names the root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Domain
    )

    $dnsRoot = [string]$Domain.DnsRoot
    $forest = [string]$Domain.Forest
    if (-not $dnsRoot -or -not $forest) {
        return 'The test cannot tell whether the scanned domain is the forest root: the domain ' +
            'controller did not return the name of the domain or of the forest.'
    }
    if ($dnsRoot -eq $forest) {
        return $null
    }

    $safeDomain = Get-MtSafeMarkdown $dnsRoot
    $safeForest = Get-MtSafeMarkdown $forest
    return "The scanned domain $safeDomain is not the forest root domain $safeForest, which " +
        'holds the objects this test reads. Run the pack against the forest root domain to ' +
        'assess them.'
}

function Get-MtAnssiAdNamingContextHead {
    <#
    .SYNOPSIS
    Returns the heads of the naming contexts of the domain and forest, from the RootDSE.

    .DESCRIPTION
    Returns Domain, Configuration and Schema, the naming contexts named by the RootDSE that
    Maester read; Held, those three followed by the DNS partitions that the domain controller
    lists in its namingContexts; and NotHeld, the DNS partitions it does not list. The DNS
    partitions are DomainDnsZones of the domain and ForestDnsZones of the forest. One in NotHeld
    is held by other domain controllers, or does not exist: a check that needs it names it as not
    assessed. Throws when the RootDSE is missing or does not name the domain, configuration or
    schema naming context, so a caller never searches an empty base.

    .PARAMETER RootDse
    The RootDSE property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdNamingContextHead -RootDse $adState.RootDSE

    Returns, for example, DC=contoso,DC=com in Domain and the partitions to search in Held.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $RootDse
    )

    $head = @([string]$RootDse.DefaultNamingContext, [string]$RootDse.ConfigurationNamingContext,
        [string]$RootDse.SchemaNamingContext)
    if (@($head | Where-Object { $_ }).Count -ne 3) {
        throw 'The RootDSE does not name the domain, configuration and schema naming contexts.'
    }
    $dns = @("DC=DomainDnsZones,$($RootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($RootDse.RootDomainNamingContext)".TrimEnd(','))
    $held, $notHeld = $dns.Where({ $RootDse.NamingContexts -contains $_ }, 'Split')
    return [PSCustomObject]@{
        Domain        = $head[0]
        Configuration = $head[1]
        Schema        = $head[2]
        Held          = [string[]]@($head + $held)
        NotHeld       = [string[]]@($notHeld)
    }
}

function Get-MtAnssiAdScannedDomain {
    <#
    .SYNOPSIS
    Returns the DNS name of the domain the scanner is connected to, or $null when unknown.

    .DESCRIPTION
    Reads the cached Domain category. The name is only used to label rows of a result table, so a
    failed read returns $null instead of failing the test.

    .EXAMPLE
    Get-MtAnssiAdScannedDomain

    Returns for example contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $adState = Get-MtADDomainState -Categories @('Domain')
        $dnsRoot = [string]$adState.Domain.DnsRoot
        if ([string]::IsNullOrEmpty($dnsRoot)) { return $null }
        return $dnsRoot
    } catch {
        Write-Verbose "The scanned domain is unknown: $($_.Exception.Message)"
        return $null
    }
}

function Get-MtAnssiAdServer {
    <#
    .SYNOPSIS
    Finds the server and cluster computer accounts of the domain.

    .DESCRIPTION
    A computer account is a cluster account when one of its service principal names starts with
    MSClusterVirtualServer/: the cluster name account and the accounts of clustered services or
    applications carry it. A computer account that is neither a cluster account nor a domain
    controller is a server when its operating system name contains Server.

    A computer account that is neither and has no operating system name may be a server whose
    operatingSystem the identity cannot read, or a computer that has none. It is in NoSystem.
    ControllerSystem says whether at least one domain controller shows its operating system, in
    its computer account or in its domain controller entry: if none does, the identity probably
    cannot read the attribute at all.

    Disabled accounts are returned too, the callers decide what to do with them. The computer
    accounts are read in one plain loop: directories can hold hundreds of thousands of computers.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdServer -Computer $computers -DomainController $entries

    Returns the server accounts in Server, the cluster accounts in Cluster, the accounts without
    an operating system in NoSystem, and ControllerSystem.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # The controllers hold the very account objects of $Computer: compare the objects, so an
    # account without a distinguished name never matches another one.
    $controllerAccounts = [System.Collections.Generic.HashSet[object]]::new(
        [System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    $controllers = @(Get-MtAnssiAdDomainController -Computer $Computer `
            -DomainController $DomainController)
    foreach ($controller in $controllers) {
        $null = $controllerAccounts.Add($controller.Computer)
    }

    $servers = [System.Collections.Generic.List[object]]::new()
    $clusters = [System.Collections.Generic.List[object]]::new()
    $noSystem = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        if (@(@($item.ServicePrincipalName) -like 'MSClusterVirtualServer/*').Count -gt 0) {
            $clusters.Add($item)
        } elseif ($controllerAccounts.Contains($item)) {
            continue
        } elseif ([string]$item.OperatingSystem -like '*Server*') {
            $servers.Add($item)
        } elseif ($null -ne $item -and [string]::IsNullOrWhiteSpace($item.OperatingSystem)) {
            $noSystem.Add($item)
        }
    }

    $controllerSystem = @(@($controllers.Computer) + $DomainController |
            Where-Object { $_.OperatingSystem -match '\S' })
    Write-Verbose "Servers: $($servers.Count), cluster accounts: $($clusters.Count)"
    return [PSCustomObject]@{
        Server           = $servers.ToArray()
        Cluster          = $clusters.ToArray()
        NoSystem         = $noSystem.ToArray()
        ControllerSystem = $controllerSystem.Count -gt 0
    }
}

function Get-MtAnssiAdServerDoubt {
    <#
    .SYNOPSIS
    Names the computers that may be stale servers, and says when a check of the servers cannot
    pass.

    .DESCRIPTION
    A computer without an operating system that is not disabled and has a stale or absent date may
    be a server. These computers are listed without preventing a pass, unless no domain controller
    shows an operating system either. Managed service accounts in ServiceAccount or found by one
    pack search (Select-MtAnssiAdUnmanagedComputer, run only when needed) are left out; if that
    search fails, they stay listed and Note says so. Returns Note, Table and Reason, which also
    names List Object mode when it may hide a server.

    .PARAMETER Server
    The result of Get-MtAnssiAdServer.
    .PARAMETER Attribute
    The date attribute that the check judges, PasswordLastSet or LastLogonDate.
    .PARAMETER Cutoff
    Computers whose date is before this date are stale.
    .PARAMETER EnabledCount
    The number of enabled servers that the check found.
    .PARAMETER ServiceAccount
    The accounts collected for the ServiceAccounts category.
    .PARAMETER State
    The state returned by Get-MtADDomainState, for the search of the managed service accounts.
    .PARAMETER Unread
    The servers that the check could not assess. They prevent a pass.
    .PARAMETER UnreadText
    What was not read of them, as the end of a sentence.

    .EXAMPLE
    Get-MtAnssiAdServerDoubt -Server $found -Attribute LastLogonDate -Cutoff $date -EnabledCount 3 `
        -ServiceAccount $adState.ServiceAccounts -State $adState -Unread @() `
        -UnreadText 'their userAccountControl was not read'

    Returns empty texts in Note and Reason when every computer shows its operating system.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Server,

        [Parameter(Mandatory)]
        [ValidateSet('PasswordLastSet', 'LastLogonDate')]
        [string] $Attribute,

        [Parameter(Mandatory)] [datetime] $Cutoff,

        [Parameter(Mandatory)] [int] $EnabledCount,

        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $ServiceAccount,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $Unread,

        [Parameter(Mandatory)]
        [string] $UnreadText
    )

    $managed = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($ServiceAccount.DistinguishedName | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $candidate = @($Server.NoSystem | Where-Object {
            $_.Enabled -ne $false -and -not $managed.Contains([string]$_.DistinguishedName) })
    $stale = @((Get-MtAnssiAdStaleComputer -Computer $candidate -Attribute $Attribute `
                -Cutoff $Cutoff -NullIsStale -IncludeDisabled).Stale)
    $unmanaged = Select-MtAnssiAdUnmanagedComputer -Stale $stale -State $State
    $possible = @($unmanaged.Stale)
    $what = @{ PasswordLastSet = 'password change'; LastLogonDate = 'logon' }[$Attribute]
    $table = Format-MtAnssiAdPossibleServer -Stale $possible -DateHeader "Last $what"
    $note = ''
    if ($possible.Count -gt 0) {
        $note = " Not judged: $($possible.Count) computers whose last $what is too old or " +
        'has no date, and whose operatingSystem has no value in the collected data. They may be ' +
        "servers: see the table of these computers.$($unmanaged.Note)"
    }

    $reason = ''
    if ($Unread.Count -gt 0) {
        $note = " $($Unread.Count) of $($Server.Server.Count) servers could not be assessed " +
        "($(Format-MtAnssiAdObjectName -InputObject $Unread)): $UnreadText.$note"
        $reason = $note.Trim()
    } elseif ($note -and -not $Server.ControllerSystem) {
        $reason = "No domain controller shows an operating system either: the identity probably " +
        "cannot read the attribute, so servers cannot be recognized.$note"
    } elseif ($EnabledCount -eq 0) {
        $reason = "No enabled server computer account was found in the collected data.$note"
    }
    if ($reason) {
        $reason = "$reason $(Get-MtAnssiAdListObjectNote -State $State)".TrimEnd() + $table
    }
    return [pscustomobject]@{ Note = $note; Table = $table; Reason = $reason }
}

function Read-MtAnssiAdRootParent {
    <#
    .SYNOPSIS
    Reads once the groups that each account or group names in memberOf, with their SIDs.

    .DESCRIPTION
    Keeps the answer for each name in RootParent of the context, a hashtable from the
    distinguished name to the list of groups (Search-MtAnssiAdDnReference), so that a group shared
    by many accounts is read once. Names already there are not searched again. An object that the
    search does not return gets an empty list. Up to 100 names go in one search. Throws when a
    search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext. Its RootParent is changed.

    .PARAMETER DistinguishedName
    The names of the accounts and groups.

    .EXAMPLE
    Read-MtAnssiAdRootParent -Context $context -DistinguishedName $names

    Completes $context.RootParent.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()]
        [string[]] $DistinguishedName
    )

    $parent = $Context.RootParent
    $name = @($DistinguishedName | Sort-Object -Unique |
            Where-Object { $_ -and -not $parent.ContainsKey($_) })
    for ($start = 0; $start -lt $name.Count; $start += 100) {
        $batch = $name[$start..([Math]::Min($start + 100, $name.Count) - 1)]
        $term = $batch | ForEach-Object {
            "(distinguishedName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $_))" }
        $rows = @(Search-MtAnssiAdDnReference -Evidence $Context.Evidence -Attribute 'memberOf' `
                -Filter "(|$(-join $term))")
        foreach ($dn in $batch) { $parent[$dn] = @() }
        foreach ($row in $rows) { $parent[$row.DistinguishedName] = @($row.Reference) }
    }
}

function Select-MtAnssiAdInactiveServer {
    <#
    .SYNOPSIS
    Classifies server computer accounts as inactive, active, or unreadable.

    .DESCRIPTION
    Evaluates enabled server computer accounts against the inactivity cutoff. When at least one
    server in the directory has a LastLogonDate value, an absent LastLogonDate on another server
    is treated as never having authenticated rather than unreadable: it falls back to
    PasswordLastSet (then Created) and marks the server inactive if older than the cutoff or absent.
    When no server has LastLogonDate, accounts missing LastLogonDate are treated as unreadable.
    Accounts whose Enabled state is null are always treated as unreadable.

    .PARAMETER Server
    The server computer objects returned by Get-MtAnssiAdServer.

    .PARAMETER Cutoff
    Servers whose last logon (or fallback timestamp when never logged on) is before this UTC
    date are reported as inactive.

    .EXAMPLE
    Select-MtAnssiAdInactiveServer -Server $servers -Cutoff $cutoff

    Returns EnabledCount, Inactive, Unread, and LogonReadable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]] $Server,

        [Parameter(Mandatory)]
        [datetime] $Cutoff
    )

    $logonReadable = @($Server | Where-Object { $null -ne $_.LastLogonDate }).Count -gt 0
    $enabledCount = 0
    $inactive = [System.Collections.Generic.List[object]]::new()
    $unread = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Server) {
        if ($item.Enabled -eq $false) { continue }
        if ($null -eq $item.Enabled) { $unread.Add($item); continue }
        $enabledCount++
        $date = $item.LastLogonDate
        if ($null -eq $date -and -not $logonReadable) { $unread.Add($item); continue }
        $effective = $date ?? $item.PasswordLastSet ?? $item.Created ?? [datetime]::MinValue
        if ($effective -lt $Cutoff) {
            $inactive.Add([PSCustomObject]@{ Computer = $item; Date = $date })
        }
    }

    return [PSCustomObject]@{
        EnabledCount  = $enabledCount
        Inactive      = $inactive.ToArray()
        Unread        = $unread.ToArray()
        LogonReadable = $logonReadable
    }
}

function Select-MtAnssiAdRowOutsideRoot {
    <#
    .SYNOPSIS
    Leaves out the rights of accounts that are administrators through the forest root domain.

    .DESCRIPTION
    In a child domain, an account or group can be privileged only through a group of the forest
    root domain. Looks these up among the trustees of the rows (Add-MtAnssiAdRootTrustee), which
    completes the trusted set of the context, and returns the rows of the others. Every row is
    returned in the forest root domain, and when the groups could not be read.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    The rights of principals outside the trusted set, with Sid.

    .EXAMPLE
    Select-MtAnssiAdRowOutsideRoot -Context $context -Row $read.Finding

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row
    )

    Add-MtAnssiAdRootTrustee -Context $Context -Sid @($Row.Sid | Where-Object { $_ })
    foreach ($item in $Row) {
        if (-not $Context.TrustedSid.Contains([string]$item.Sid)) { $item }
    }
}

function Test-MtAnssiAdRootAdminMember {
    <#
    .SYNOPSIS
    Tells whether an account or group of a child domain is in an administrator group of the root.

    .DESCRIPTION
    Schema Admins (518), Enterprise Admins (519) and Enterprise Key Admins (527) of the forest
    root can hold accounts and groups of every domain of the forest. Their members cannot be read
    in a child domain, but the memberOf attribute of a member there names them when the domain
    controller is a global catalog (Microsoft, "User Security Attributes": it then shows all
    universal groups). Reads memberOf of the principal, of its primary group and of the groups
    found, upwards (Read-MtAnssiAdRootParent), and compares the SID of each group named.

    Goes up only through a group of this domain that is known to be a security group
    (Get-MtAnssiAdGroupTokenState): a distribution group gives its members no right. A group that
    stands for ordinary accounts (Test-MtAnssiAdBroadSid) does not count either. A principal that
    is itself such a group is no member. Stops after 20 groups in a chain.

    $false proves nothing: the domain controller may not be a global catalog, memberOf may not be
    readable, the groups of the root domain are not followed, since a search here does not find
    them, and a domain local group of the root, such as Administrators, is never shown. Throws
    when a search fails.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Entry
    The entry of the principal in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Test-MtAnssiAdRootAdminMember -Context $context -Entry $entry

    Returns $true for a member of Enterprise Admins of the forest root.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $Entry
    )

    $admin = 518, 519, 527 | ForEach-Object { "$($Context.ForestRootSid)-$_" }
    $index = $Context.Privileged.Index
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $next = @($Entry; $index.BySid["$($Context.DomainSid)-$($Entry.PrimaryGroupId)"])
    # The principal, then at most 20 groups.
    foreach ($step in 0..20) {
        $name = @($next | Where-Object {
                $_ -and ($_.Kind -ne 'Group' -or (Test-MtAnssiAdRootPathGroup -Entry $_)) } |
                ForEach-Object { [string]$_.Item.DistinguishedName } |
                Where-Object { $seen.Add($_) })
        if ($name.Count -eq 0) { return $false }
        Write-Verbose "Step $step up from $($Entry.Item.Name): $($name.Count) names."
        Read-MtAnssiAdRootParent -Context $Context -DistinguishedName $name
        $group = @($name | ForEach-Object { $Context.RootParent[$_] })
        if (@($group | Where-Object { $_.Sid -in $admin }).Count -gt 0) { return $true }
        $next = @($group | ForEach-Object { $index.ByDn[$_.DistinguishedName] })
    }
    return $false
}
