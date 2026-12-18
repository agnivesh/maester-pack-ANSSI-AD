function Get-MtAnssiAdCriticalTarget {
    <#
    .SYNOPSIS
    Lists the objects ANSSI needs to read to analyse a domain, and how to find each one.

    .DESCRIPTION
    ANSSI names AdminSDHolder, the Administrator (RID 500) and krbtgt (RID 502) accounts, Domain
    Admins (RID 512), Schema Admins (RID 518) and Enterprise Admins (RID 519). The last two are
    groups of the forest root domain and are listed only for it. AdminSDHolder is looked up by
    name in CN=System of the domain (its name is not translated); the others by objectSid in the
    whole domain, since their names are translated in localized installations.

    Returns one object per target with Object (a label), SearchBase, Scope and Filter, in the
    order above.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER NamingContext
    The distinguished name of the domain naming context.

    .PARAMETER IsForestRoot
    The domain is the forest root domain.

    .EXAMPLE
    Get-MtAnssiAdCriticalTarget -DomainSid $sid -NamingContext 'DC=contoso,DC=com' -IsForestRoot

    Returns the six targets.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [string] $NamingContext,

        [switch] $IsForestRoot
    )

    $wanted = @(@(500, 'Administrator'), @(502, 'krbtgt'), @(512, 'Domain Admins'))
    if ($IsForestRoot) { $wanted += @(@(518, 'Schema Admins'), @(519, 'Enterprise Admins')) }

    [pscustomobject]@{
        Object     = 'AdminSDHolder'
        SearchBase = "CN=System,$NamingContext"
        Scope      = 'OneLevel'
        Filter     = '(&(objectClass=container)(cn=AdminSDHolder))'
    }
    foreach ($pair in $wanted) {
        [pscustomobject]@{
            Object     = "$($pair[1]) (RID $($pair[0]))"
            SearchBase = $NamingContext
            Scope      = 'Subtree'
            Filter     = "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid "$DomainSid-$($pair[0])"))"
        }
    }
}

function Get-MtAnssiAdCriticalObjectScope {
    <#
    .SYNOPSIS
    Finds which critical objects to read in the domain from Maester's data, or says why not.

    .DESCRIPTION
    The accounts and groups are found by the domain SID (Get-MtAnssiAdDomainSid). Schema Admins
    and Enterprise Admins exist only in the forest root domain, which is the domain scanned when
    the RootDSE names the same root and default naming contexts. A domain controller of another
    domain holds no copy of them in the partitions that it answers for, so their permissions
    cannot be read there, even when the SID of the root is known.

    Returns Target (the objects of Get-MtAnssiAdCriticalTarget), Note and Reason. Note says,
    outside the forest root domain, that the two groups were not checked; it is empty in the
    root domain. Reason is a sentence to skip the test with, and Target empty, when the domain
    or the RootDSE was not returned, the domain SID was not read, or the RootDSE does not name
    both naming contexts; it is $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $scope = Get-MtAnssiAdCriticalObjectScope -State $adState

    Returns the six targets in the forest root domain, four in a child domain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $scope = [pscustomobject]@{ Target = @(); Note = ''; Reason = $null }
    $scope.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain', 'RootDSE'
    if ($scope.Reason) { return $scope }

    $domainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    if (-not $domainSid) {
        $scope.Reason = 'The SID of the domain was not read: the accounts and groups to check ' +
        'are found by it.'
        return $scope
    }
    $default = [string]$State.RootDSE.DefaultNamingContext
    $root = [string]$State.RootDSE.RootDomainNamingContext
    if (-not $default -or -not $root) {
        $scope.Reason = 'The RootDSE does not name the domain and the forest root domain: the ' +
        'objects to check depend on both.'
        return $scope
    }

    if ($default -ne $root) {
        $scope.Note = 'Schema Admins (518) and Enterprise Admins (519) belong to the forest root ' +
        'domain, so a domain controller of this domain cannot show their permissions. They were ' +
        'not checked: run the pack against the forest root domain too. '
    }
    $scope.Target = @(Get-MtAnssiAdCriticalTarget -DomainSid $domainSid -NamingContext $default `
            -IsForestRoot:($default -eq $root))
    return $scope
}

function Get-MtAnssiAdCurrentIdentity {
    <#
    .SYNOPSIS
    Names the identity that the pack's own LDAP connection binds as.

    .DESCRIPTION
    The pack binds with no credential, so the directory sees the identity running PowerShell. On
    Windows this returns the name of the logged-on Windows account, for example CONTOSO\alice.
    Elsewhere the bind uses the default Kerberos ticket of the local user, whose principal name
    the pack cannot read, so this names the local user and the system instead.

    .EXAMPLE
    Get-MtAnssiAdCurrentIdentity

    Returns 'CONTOSO\alice' on Windows, or 'local user alice on Linux (its default Kerberos
    ticket)' elsewhere.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($IsWindows) {
        return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    $system = if ($IsMacOS) { 'macOS' } else { 'Linux' }
    return "local user $([Environment]::UserName) on $system (its default Kerberos ticket)"
}

function Get-MtAnssiAdReadContext {
    <#
    .SYNOPSIS
    Says who reads the directory when the pack reads it with its own LDAP connection.

    .DESCRIPTION
    Maester core does not collect everything the checks need, so the pack reads some data itself
    (Search-MtAnssiAdLdap), on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester (Get-MtAnssiAdCurrentIdentity). A test that
    reads states these facts in its result.

    Returns Identity, and SafeIdentity, Server and TlsMode escaped for markdown, and
    CredentialNote: when Maester was given a credential (Get-MtSession shows ADCredential), the
    pack cannot use it and reads anyway as the current identity, and the note says so; otherwise
    it is empty.

    .PARAMETER State
    The state returned by Get-MtADDomainState; its ProtocolEvidence gives the connection details.

    .EXAMPLE
    $context = Get-MtAnssiAdReadContext -State $adState

    Returns the facts to put in a test result about the pack's own read.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $identity = Get-MtAnssiAdCurrentIdentity
    $safeIdentity = Get-MtSafeMarkdown $identity
    $credentialNote = ''
    if ($null -ne (Get-MtSession).ADCredential) {
        $credentialNote = " Maester's own connection uses the credential it was given; the pack " +
        "cannot use it and reads as $safeIdentity, whose read access can differ."
    }

    $evidence = $State.ProtocolEvidence
    return [pscustomobject]@{
        Identity       = $identity
        SafeIdentity   = $safeIdentity
        Server         = Get-MtSafeMarkdown ([string]$evidence.ResolvedServer)
        TlsMode        = Get-MtSafeMarkdown ([string]$evidence.TlsMode)
        CredentialNote = $credentialNote
    }
}

function Search-MtAnssiAdLdapUser {
    <#
    .SYNOPSIS
    Reads the user accounts of the domain over LDAP, on the domain controller and with the TLS
    mode of Maester's connection.

    .DESCRIPTION
    Runs one search with Search-MtAnssiAdLdap, as the identity running Maester, under
    DefaultNamingContext with a fixed filter, (&(objectCategory=person)(objectClass=user)), and
    fixed attributes: distinguishedName, sAMAccountName, userAccountControl and primaryGroupID.
    Each entry becomes a row from ConvertTo-MtAnssiAdLdapUser. It throws whenever
    Search-MtAnssiAdLdap throws, so a caller never works on part of the users.

    That filter misses a user that hides its class or its category, because a value the identity
    cannot read does not match (MS-ADTS 3.1.1.4.3). With AnyClass the same search also returns,
    whatever their class, the accounts that can have a modified primary group: every account
    whose sAMAccountType is that of a user, every account in a group other than 513, 514 and 515,
    the users and domain controllers in 515, and the computers in 513 or 514. The ordinary
    computers are not returned. sAMAccountType and primaryGroupID are indexed. Each row then has
    the Type of Get-MtAnssiAdAccountType. An account that hides its class and also its primary
    group or its account type can still be missed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER AnyClass
    Also return the accounts described above, and give every row its Type.

    .EXAMPLE
    Search-MtAnssiAdLdapUser -Evidence $adState.ProtocolEvidence

    Returns one row for each user account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [switch] $AnyClass
    )

    $filter = '(&(objectCategory=person)(objectClass=user))'
    $attributes = 'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID'
    if ($AnyClass) {
        # 67119616: PARTIAL_SECRETS, SERVER_TRUST, INTERDOMAIN_TRUST or NORMAL_ACCOUNT.
        # 12288: SERVER_TRUST or WORKSTATION_TRUST.
        $filter = "(|$filter(sAMAccountType=805306368)" +
        '(primaryGroupID<=512)(primaryGroupID>=516)' +
        '(&(primaryGroupID=515)(userAccountControl:1.2.840.113556.1.4.804:=67119616))' +
        '(&(|(primaryGroupID=513)(primaryGroupID=514))(|(sAMAccountType=805306369)' +
        '(userAccountControl:1.2.840.113556.1.4.804:=12288))))'
        $attributes += 'objectClass', 'sAMAccountType'
    }
    $entries = Search-MtAnssiAdLdap -Evidence $Evidence -Filter $filter -Attribute $attributes
    $rows = foreach ($entry in $entries) {
        $row = ConvertTo-MtAnssiAdLdapUser -DistinguishedName $entry.DistinguishedName `
            -Attribute $entry.Attribute
        if ($AnyClass) {
            $type = Get-MtAnssiAdAccountType -Attribute $entry.Attribute
            $row | Add-Member -NotePropertyName 'Type' -NotePropertyValue $type
        }
        $row
    }
    return @($rows)
}

function Get-MtAnssiAdDirectUser {
    <#
    .SYNOPSIS
    Reads the user accounts with the pack's own LDAP connection and says how they were read.

    .DESCRIPTION
    Maester core does not collect every attribute of the user accounts, such as primaryGroupID.
    This reads them with Search-MtAnssiAdLdapUser -AnyClass on the domain controller and with the
    TLS mode of Maester's connection, as the identity running Maester
    (Get-MtAnssiAdReadContext).

    Returns User, Other, Identity and Note. User holds the rows read, or $null when the users were
    not read: the read failed, or returned no account (a domain always holds some, so an empty
    answer points to missing read access). Note is a markdown-safe sentence for the result: how
    and as whom the users were read, or why they were not assessed, with the error on one line.
    Other holds the computers and the accounts of unknown type that the search returned with
    them.

    When Maester was given a credential (Get-MtSession shows ADCredential), the pack cannot use
    it: it reads anyway as the current identity and the note says so.

    Nothing is cached: every call reads the directory again, so a later run never reuses old
    users.

    .PARAMETER State
    The state returned by Get-MtADDomainState; its ProtocolEvidence gives the connection details.

    .EXAMPLE
    $read = Get-MtAnssiAdDirectUser -State $adState

    Returns the user rows in $read.User and a sentence for the test result in $read.Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $context = Get-MtAnssiAdReadContext -State $State
    $user = $null
    $other = @()
    try {
        $found = @(Search-MtAnssiAdLdapUser -Evidence $State.ProtocolEvidence -AnyClass |
                Where-Object { $null -ne $_ })
        $rows = @($found | Where-Object { $_.Type -eq 'User' })
        $other = @($found | Where-Object { $_.Type -in 'Computer', 'Unknown' })
        if ($rows.Count -gt 0) {
            $user = $rows
            $note = "The $($rows.Count) user accounts were read by the pack as " +
            "$($context.SafeIdentity) from $($context.Server) over $($context.TlsMode), the " +
            "domain controller and TLS mode of Maester's connection."
        } else {
            $note = 'User accounts were not assessed: the pack, reading as ' +
            "$($context.SafeIdentity), received none. A domain always holds them: the identity " +
            'may lack read access.'
        }
    } catch {
        $note = Format-MtAnssiAdReadFailure -Subject 'User accounts' -ErrorRecord $_ `
            -SafeIdentity $context.SafeIdentity
    }

    return [pscustomobject]@{
        User     = $user
        Other    = $other
        Identity = $context.Identity
        Note     = $note + $context.CredentialNote
    }
}

function Search-MtAnssiAdCriticalTarget {
    <#
    .SYNOPSIS
    Reads one critical object with its owner and DACL, giving nothing when it is hidden.

    .DESCRIPTION
    Runs Search-MtAnssiAdObjectSecurity for one target of Get-MtAnssiAdCriticalTarget. When the
    search answers noSuchObject (Test-MtAnssiAdNoSuchObject), the base searched is missing or
    hidden from the identity that reads, which is what ANSSI-AD-005 reports: nothing is
    returned, as for an object the search does not find. Any other error is thrown again.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Target
    One object of Get-MtAnssiAdCriticalTarget, with SearchBase, Scope and Filter.

    .EXAMPLE
    Search-MtAnssiAdCriticalTarget -Evidence $evidence -Target $target

    Returns the object read, or nothing when it is missing or hidden.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [object] $Target
    )

    try {
        return @(Search-MtAnssiAdObjectSecurity -Evidence $Evidence -SearchBase $Target.SearchBase `
                -Scope $Target.Scope -Filter $Target.Filter)
    } catch {
        if (Test-MtAnssiAdNoSuchObject -ErrorRecord $_) { return @() }
        throw
    }
}

function Read-MtAnssiAdCriticalObject {
    <#
    .SYNOPSIS
    Reads the owner and DACL of the objects ANSSI needs, and says which cannot be read.

    .DESCRIPTION
    Lists the targets of the domain (Get-MtAnssiAdCriticalObjectScope) and reads each one with
    Search-MtAnssiAdObjectSecurity, as the identity running Maester. Returns Row, Note and Reason.

    Row holds one object per target with Object, DistinguishedName and Problem: 'Not found by
    the identity that read' when the search returned nothing or answered noSuchObject (the
    object, or the container searched, is missing or hidden from that identity:
    Search-MtAnssiAdCriticalTarget), the reason the security descriptor cannot be judged, or
    $null when the owner and DACL were read. Note says how and as whom the objects were read,
    after the note that Schema Admins and Enterprise Admins were not checked outside the forest
    root domain.

    Reason is set, and Row $null, when the domain, its SID or the RootDSE was not read, or a
    search failed for another reason (connection, bind): the error then names the identity.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $read = Read-MtAnssiAdCriticalObject -State $adState

    Returns the critical objects in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Row = $null; Note = $null; Reason = $null }
    $scope = Get-MtAnssiAdCriticalObjectScope -State $State
    $result.Reason = $scope.Reason
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = foreach ($item in $scope.Target) {
            $found = @(Search-MtAnssiAdCriticalTarget -Evidence $State.ProtocolEvidence `
                    -Target $item)
            [pscustomobject]@{
                Object            = $item.Object
                DistinguishedName = @($found.DistinguishedName)[0]
                Problem           = if ($found.Count -eq 0) {
                    'Not found by the identity that read'
                } else { $found[0].Problem }
            }
        }
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject 'The critical objects' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    $result.Row = @($rows)
    $result.Note = $scope.Note + (Format-MtAnssiAdReadNote -Context $context `
            -Subject "The critical objects ($($scope.Target.Count))")
    return $result
}

function Read-MtAnssiAdObject {
    <#
    .SYNOPSIS
    Reads directory objects with the pack's own search, or says why they were not read.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap under each search base, as the identity running Maester. Returns Row
    (the entries, or $null), Hidden, Note (what was read, how many, and as whom) and Reason, a
    markdown-safe sentence to skip the test with when Maester returned no details of its
    connection or no RootDSE, the RootDSE did not name the naming context of a search base (it is
    empty or ends with a comma), a search failed, or RequireRow is set and no entry was found.

    With Class, the classes are picked after the search (Split-MtAnssiAdClassRow). Hidden then
    holds the objects that hide their class: a filter on it would miss them without a trace.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Subject
    What is read, in the plural and without article.

    .PARAMETER SearchBase
    The distinguished names to search under, each one with Subtree scope.

    .PARAMETER Filter
    The LDAP filter. The default is true for every object (MS-ADTS 3.1.1.3.1.3.1).

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes.

    .PARAMETER Class
    The classes to keep. Attribute must hold objectClass then.

    .PARAMETER RequireRow
    No entry at all is a reason not to judge: every forest holds such objects.

    .EXAMPLE
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' -SearchBase $base `
        -Class 'displaySpecifier' -Attribute 'name', 'objectClass' -RequireRow

    Returns the display specifiers in $read.Row, or the reason to skip in $read.Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string[]] $SearchBase,

        [string] $Filter = '(objectClass=*)',

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [string[]] $BinaryAttribute = @(),

        [string[]] $Class = @(),

        [switch] $RequireRow
    )
    $result = [pscustomobject]@{ Row = $null; Hidden = @(); Note = $null; Reason = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'ProtocolEvidence',
    'RootDSE'
    if (-not $result.Reason -and @($SearchBase -match '^\s*$|,$').Count -gt 0) {
        $result.Reason = "The RootDSE does not name the naming context to read the $Subject from."
    }
    if ($result.Reason) { return $result }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $rows = @(foreach ($base in $SearchBase) {
                Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                    -Filter $Filter -Attribute $Attribute -BinaryAttribute $BinaryAttribute
            })
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject "The $Subject" -ErrorRecord $_ `
                -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    $picked = Split-MtAnssiAdClassRow -Row $rows -Class $Class -SearchBase $SearchBase
    $result.Hidden = $picked.Hidden
    $gap = Format-MtAnssiAdHiddenClassGap -Count $picked.Hidden.Count -Kind $Subject
    if ($RequireRow -and $picked.Row.Count -eq 0) {
        $result.Reason = "${gap}The pack, reading as $($context.SafeIdentity), found no " +
        "$Subject. Every forest holds them: the identity may lack read access." +
        $context.CredentialNote
        return $result
    }
    $result.Row = $picked.Row
    $count = $picked.Row.Count
    $result.Note = Format-MtAnssiAdReadNote -Subject "The $Subject ($count)" -Context $context
    return $result
}
