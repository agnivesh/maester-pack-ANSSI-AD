function Get-MtAnssiAdControllerName {
    <#
    .SYNOPSIS
    Collects the names by which a delegation target can name a domain controller.

    .DESCRIPTION
    Returns Host, a hashtable whose keys are the DNS names and short names of the domain
    controllers and the host part of every service principal name of their computer accounts,
    and Spn, a hashtable whose keys are those service principal names. The host parts catch the
    alternate names of a domain controller (netdom computername /add registers them as HOST/
    names only): the KDC maps cifs/, ldap/, http/ and the other service classes of
    sPNMappings to HOST/, so a delegation to any service on such a name reaches the domain
    controller. Hashtable keys ignore case, as the directory does. Empty values are left
    out.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    $names = Get-MtAnssiAdControllerName -Controller $controllers

    Returns the two lookups for Select-MtAnssiAdPrivilegedSpn.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $hostName = @{}
    $spn = @{}
    foreach ($item in $Controller) {
        foreach ($name in @($item.Computer.DnsHostName, $item.Computer.Name)) {
            if ($name) { $hostName[[string]$name] = $true }
        }
        foreach ($name in $item.Computer.ServicePrincipalName) {
            if (-not $name) { continue }
            $spn[[string]$name] = $true
            $spnHost = Get-MtAnssiAdSpnHost -ServicePrincipalName $name
            if ($spnHost) { $hostName[$spnHost] = $true }
        }
    }
    return [pscustomobject]@{ Host = $hostName; Spn = $spn }
}

function Get-MtAnssiAdControllerWithoutSysvolDfsr {
    <#
    .SYNOPSIS
    Finds the domain controllers that have no SYSVOL subscription of the DFS Replication service.

    .DESCRIPTION
    A domain controller that replicates SYSVOL with DFS Replication has a subscription object
    named CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings below its computer
    account. A controller without it does not replicate SYSVOL with DFS Replication: it still uses
    the obsolete File Replication Service (NTFRS), or its replication is broken.

    The distinguished names are compared without regard to case. A controller whose distinguished
    name was not collected cannot be matched with a subscription and is left out: the caller
    counts it as not assessed.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Subscription
    The DFS Replication subscriptions, as collected for the DfsrSubscriptions category.

    .EXAMPLE
    Get-MtAnssiAdControllerWithoutSysvolDfsr -Controller $controllers -Subscription $subscriptions

    Returns the controllers without a SYSVOL subscription.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Subscription
    )

    $subscriptionPrefix = 'CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings,'

    $subscribed = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Subscription) {
        $null = $subscribed.Add([string]$item.DistinguishedName)
    }

    $missing = [System.Collections.Generic.List[object]]::new()
    $assessable = @($Controller | Where-Object {
            $_.Computer -and -not (Get-MtAnssiAdIncompleteObject -InputObject @($_.Computer) `
                    -Property 'DistinguishedName')
        })
    foreach ($item in $assessable) {
        $expected = $subscriptionPrefix + [string]$item.Computer.DistinguishedName
        if (-not $subscribed.Contains($expected)) {
            $missing.Add($item)
        }
    }

    return $missing.ToArray()
}

function Get-MtAnssiAdDcCryptoCondition {
    <#
    .SYNOPSIS
    Lists the weak Kerberos encryption settings of one domain controller, with their ANSSI grade.

    .DESCRIPTION
    Applies the thresholds of the ANSSI checkpoint vuln_dc_crypto to the
    msDS-SupportedEncryptionTypes value and the userAccountControl of a domain controller:
    - grade 2, 'DES enabled': DES-CBC-CRC (0x1) or DES-CBC-MD5 (0x2) set, or USE_DES_KEY_ONLY
      (0x200000) in userAccountControl;
    - grade 3, 'No AES128 or AES256': neither 0x8 nor 0x10 set (an empty value counts as 0);
    - grade 4, 'RC4 enabled': RC4 (0x4) set.

    Returns the conditions found, each with Grade and Text, and Complete: false when the value is
    not a number or userAccountControl was not read, so that the conditions found may not be
    all of them.

    .PARAMETER Types
    The value of msDS-SupportedEncryptionTypes as text, or $null when not set.

    .PARAMETER AccountControl
    The value of userAccountControl as text, or $null when not read.

    .EXAMPLE
    Get-MtAnssiAdDcCryptoCondition -Types '28' -AccountControl '532480'

    Returns Complete $true and one condition, grade 4 'RC4 enabled'.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [string] $Types,

        [AllowNull()]
        [string] $AccountControl
    )

    $value = 0
    $hasValue = [string]::IsNullOrEmpty($Types) -or [int]::TryParse($Types, [ref]$value)
    $flags = 0
    $hasFlags = [int]::TryParse([string]$AccountControl, [ref]$flags)

    $conditions = [System.Collections.Generic.List[object]]::new()
    if (($value -band 0x3) -ne 0 -or ($flags -band 0x200000) -ne 0) {
        $conditions.Add([pscustomobject]@{ Grade = 2; Text = 'DES enabled' })
    }
    if ($hasValue -and ($value -band 0x18) -eq 0) {
        $conditions.Add([pscustomobject]@{ Grade = 3; Text = 'No AES128 or AES256' })
    }
    if (($value -band 0x4) -ne 0) {
        $conditions.Add([pscustomobject]@{ Grade = 4; Text = 'RC4 enabled' })
    }

    return [pscustomobject]@{
        Condition = $conditions.ToArray()
        Complete  = $hasValue -and $hasFlags
    }
}

function Get-MtAnssiAdDcCryptoFinding {
    <#
    .SYNOPSIS
    Judges the Kerberos encryption types of each domain controller against ANSSI's thresholds.

    .DESCRIPTION
    Joins each domain controller to the row the pack read for it, by distinguished name without
    regard to case, and returns one object per controller with Name, DistinguishedName, Type,
    Types (the value of msDS-SupportedEncryptionTypes), Grade (the most severe grade found, or
    $null), Condition (the findings as text) and Assessed. A controller without a row, with a
    value that is not a number or with userAccountControl not read is not assessed, even when a
    finding is made anyway: the findings may then not be all of them.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-SupportedEncryptionTypes and
    userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdDcCryptoFinding -Controller $controllers -Row $rows

    Returns one object per domain controller.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Row
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $types = $null
        $result = [pscustomobject]@{ Condition = @(); Complete = $false }
        if ($null -ne $read) {
            $types = @($read.Attribute['msDS-SupportedEncryptionTypes'])[0]
            $result = Get-MtAnssiAdDcCryptoCondition -Types $types `
                -AccountControl (@($read.Attribute['userAccountControl'])[0])
        }
        $grades = @($result.Condition | ForEach-Object { $_.Grade })
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Type              = $item.Type
            Types             = $types
            Grade             = ($grades | Measure-Object -Minimum).Minimum
            Condition         = @($result.Condition | ForEach-Object { $_.Text }) -join ', '
            Assessed          = $result.Complete
        }
    }
}

function Get-MtAnssiAdDomainControllerType {
    <#
    .SYNOPSIS
    Returns whether a computer account is a writable or a read-only domain controller, or nothing.

    .DESCRIPTION
    The type is read from the first of three signs that answers, strongest first:

    1. The userAccountControl account flags, set when the server is promoted:
       PARTIAL_SECRETS_ACCOUNT (0x04000000) makes a ReadOnly controller, SERVER_TRUST_ACCOUNT
       (0x2000) a Writable one. PARTIAL_SECRETS_ACCOUNT wins when both are set.
    2. The domain controller entry (NTDS Settings object) that points to the computer: ReadOnly
       when its IsReadOnly is true (class nTDSDSARO), Writable otherwise.
    3. The primary group, which an administrator can change: 521 (Read-only Domain Controllers)
       makes a ReadOnly controller, 516 (Domain Controllers) a Writable one.

    A userAccountControl value that was not read is not taken as a cleared value: the next sign
    answers. Nothing is returned when no sign says domain controller.

    .PARAMETER Computer
    The computer account, as collected for the Computers category.

    .PARAMETER Entry
    The domain controller entry that points to the computer, or $null.

    .EXAMPLE
    Get-MtAnssiAdDomainControllerType -Computer $computer -Entry $null

    Returns Writable for a computer with userAccountControl 532480.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Computer,

        [AllowNull()]
        [object] $Entry
    )

    $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $Computer.UserAccountControl
    if ($null -ne $flags) {
        if (($flags -band 0x04000000) -ne 0) { return 'ReadOnly' }
        if (($flags -band 0x2000) -ne 0) { return 'Writable' }
    }

    if ($null -ne $Entry) {
        if ($Entry.IsReadOnly -eq $true) { return 'ReadOnly' }
        return 'Writable'
    }

    $typeByGroup = @{ 521 = 'ReadOnly'; 516 = 'Writable' }
    $group = 0
    $null = [int]::TryParse([string]$Computer.PrimaryGroupId, [ref]$group)
    return $typeByGroup[$group]
}

function Get-MtAnssiAdDomainController {
    <#
    .SYNOPSIS
    Finds the computer accounts of the domain controllers of the domain.

    .DESCRIPTION
    A computer account is a domain controller when its userAccountControl has
    PARTIAL_SECRETS_ACCOUNT or SERVER_TRUST_ACCOUNT, when a domain controller entry of the
    configuration partition points to it through its server reference, or when its primary group
    is Domain Controllers (516) or Read-only Domain Controllers (521). The order in which these
    signs decide between Writable and ReadOnly is given by Get-MtAnssiAdDomainControllerType.

    The entries of read-only domain controllers (class nTDSDSARO, a subclass of nTDSDSA) are
    collected with the writable ones; their IsReadOnly is true. The collector reports IsReadOnly
    as false when it cannot read it, so an unreadable read-only entry looks writable.

    The computer accounts are read in one plain loop: directories can hold hundreds of thousands of
    computers and a script block per account is several times slower.

    Domain controller entries of other domains of the forest have no computer account in the
    collected data and are not returned.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdDomainController -Computer $computers -DomainController $entries

    Returns one object per domain controller with its Type (Writable or ReadOnly), the
    DistinguishedName and Computer account, the DomainController entry that points to it or null,
    and the EntryType (Writable, ReadOnly, or null without an entry).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $entryByComputer = @{}
    foreach ($entry in $DomainController) {
        $reference = [string]$entry.ServerReference
        if ($reference) {
            $entryByComputer[$reference] = $entry
        }
    }

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        $distinguishedName = [string]$item.DistinguishedName
        $entry = $null
        if ($distinguishedName) { $entry = $entryByComputer[$distinguishedName] }

        $type = Get-MtAnssiAdDomainControllerType -Computer $item -Entry $entry
        if (-not $type) { continue }

        $entryType = $null
        if ($null -ne $entry) {
            $entryType = if ($entry.IsReadOnly -eq $true) { 'ReadOnly' } else { 'Writable' }
        }
        $found.Add([PSCustomObject]@{
                Type              = $type
                DistinguishedName = $item.DistinguishedName
                Computer          = $item
                DomainController  = $entry
                EntryType         = $entryType
            })
    }

    Write-Verbose "Domain controller computer accounts found: $($found.Count)"
    return $found.ToArray()
}

function Get-MtAnssiAdDcDelegation {
    <#
    .SYNOPSIS
    Reads the constrained delegations of the domain and keeps those to a domain controller or to
    krbtgt.

    .DESCRIPTION
    Shared by ANSSI-AD-008 and ANSSI-AD-010. Finds the domain controllers among the collected
    computers, then reads with the pack's own search every account that has
    msDS-AllowedToDelegateTo, with sAMAccountName, objectClass and userAccountControl, as the
    identity running Maester. Returns Reason, Account, UnreadText and ReadNote: Reason is the
    sentence to skip with when the computers or the domain controller entries are missing or
    empty, no domain controller is found, or the read fails; otherwise Account holds the objects
    of Get-MtAnssiAdPrivilegedDelegation, UnreadText counts the accounts the search returned
    without msDS-AllowedToDelegateTo values (Format-MtAnssiAdUnreadDelegation; empty when there
    are none), ReadNote says how the pack read them and which domain controllers it considered
    (Format-MtAnssiAdForeignController), and ForeignGap says why the check must not pass: entries
    without a host name, or targets named by a GUID that no known controller holds; with
    ProtocolTransitionOnly only for the accounts that may have protocol transition. The
    domain controller entries of the configuration partition that have no computer account here,
    those of other domains, are matched by host name.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER ProtocolTransitionOnly
    Leaves the accounts known to have no protocol transition out of UnreadText.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, to find the delegations to a service of any
    privileged account too (Add-MtAnssiAdPrivilegedTarget). Without it only those to a domain
    controller or to krbtgt are found.

    .EXAMPLE
    $read = Get-MtAnssiAdDcDelegation -State $adState

    Returns the accounts that delegate to a privileged service, or the reason to skip.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [switch] $ProtocolTransitionOnly,

        [AllowNull()]
        [object] $Privileged
    )

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); UnreadText = ''; ReadNote = ''; ForeignGap = ''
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
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter '(msDS-AllowedToDelegateTo=*)' -Attribute 'sAMAccountName', 'objectClass',
                'userAccountControl', 'msDS-AllowedToDelegateTo')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The constrained delegations' -SafeIdentity $context.SafeIdentity
        return $result
    }

    $foreign = Get-MtAnssiAdForeignController -Computer $State.Computers `
        -Controller $controllers -DomainController $State.DomainControllers
    $result.Account = @(Get-MtAnssiAdPrivilegedDelegation -Row $rows -Controller $controllers `
            -ForeignHost $foreign.Host)
    $result.UnreadText = Format-MtAnssiAdUnreadDelegation -Row $rows `
        -ProtocolTransitionOnly:$ProtocolTransitionOnly
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) accounts with constrained delegation"
    $result = Add-MtAnssiAdPrivilegedTarget -Result $result -Row $rows `
        -Controller $controllers -Privileged $Privileged -ForeignHost $foreign.Host
    $gapRow = $rows
    if ($ProtocolTransitionOnly) { $gapRow = @(Select-MtAnssiAdTransitionRow -Row $rows) }
    $text = Format-MtAnssiAdForeignController -Foreign $foreign -Row $gapRow `
        -ControllerSpn (Get-MtAnssiAdControllerName -Controller $controllers).Spn
    $result.ForeignGap = $text.Gap
    $result.ReadNote = "$($result.ReadNote) $($text.Note)".Trim()
    return $result
}

function Get-MtAnssiAdDcInconsistency {
    <#
    .SYNOPSIS
    Finds the inconsistent attributes of domain controller computer accounts.

    .DESCRIPTION
    A writable domain controller computer account must have the SERVER_TRUST_ACCOUNT and
    TRUSTED_FOR_DELEGATION flags in userAccountControl and a writable domain controller entry (a
    server object with an NTDS Settings child of class nTDSDSA) that points to it.

    A read-only domain controller computer account must have the PARTIAL_SECRETS_ACCOUNT,
    TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION and WORKSTATION_TRUST_ACCOUNT flags. The entry that
    points to it, if any, must be read-only (class nTDSDSARO). A read-only account without an
    entry is not reported: a staged account gets its NTDS Settings object only when a server is
    attached to it.

    The flags of an account whose userAccountControl was not read are not checked: they are
    neither reported nor taken as set. The caller finds these accounts with
    ConvertTo-MtAnssiAdUserAccountControl and reports them as not assessed.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Get-MtAnssiAdDcInconsistency -Controller $controllers

    Returns one object with Name, DistinguishedName, Type and Problem for each inconsistency.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller
    )

    # The leading commas keep each flag an array instead of letting the outer array flatten it.
    $requiredFlags = @{
        Writable = @(
            , @('SERVER_TRUST_ACCOUNT', 0x2000)
            , @('TRUSTED_FOR_DELEGATION', 0x80000)
        )
        ReadOnly = @(
            , @('PARTIAL_SECRETS_ACCOUNT', 0x04000000)
            , @('TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION', 0x01000000)
            , @('WORKSTATION_TRUST_ACCOUNT', 0x1000)
        )
    }
    $entryProblem = @{
        'Writable:'         = 'No domain controller entry (server object with an NTDS Settings ' +
        'object of class nTDSDSA) points to the computer account.'
        'Writable:ReadOnly' = 'A read-only domain controller entry (NTDS Settings object of ' +
        'class nTDSDSARO) points to this writable domain controller.'
        'ReadOnly:Writable' = 'A writable domain controller entry (NTDS Settings object of class ' +
        'nTDSDSA) points to this read-only domain controller.'
    }

    $problems = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Controller) {
        $texts = [System.Collections.Generic.List[string]]::new()
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.Computer.UserAccountControl
        foreach ($required in $requiredFlags[$item.Type]) {
            if ($null -ne $flags -and ($flags -band $required[1]) -ne $required[1]) {
                $texts.Add("The userAccountControl attribute lacks the $($required[0]) flag.")
            }
        }

        $key = '{0}:{1}' -f $item.Type, $item.EntryType
        if ($entryProblem.ContainsKey($key)) {
            $texts.Add($entryProblem[$key])
        }

        foreach ($text in $texts) {
            $problems.Add([PSCustomObject]@{
                    Name              = $item.Computer.Name
                    DistinguishedName = $item.Computer.DistinguishedName
                    Type              = $item.Type
                    Problem           = $text
                })
        }
    }

    return $problems.ToArray()
}

function Get-MtAnssiAdDcResourceDelegation {
    <#
    .SYNOPSIS
    Finds the domain controllers, krbtgt accounts and other privileged accounts on which
    resource-based constrained delegation is configured.

    .DESCRIPTION
    Resource-based constrained delegation is configured on the target account, in its
    msDS-AllowedToActOnBehalfOfOtherIdentity attribute, a security descriptor that lists the
    accounts allowed to delegate to it. Returns one object for each row whose distinguished name
    is that of a domain controller (compared without regard to case), whose sAMAccountName is
    krbtgt or krbtgt_ followed by a number (the krbtgt account of a read-only domain controller,
    as Windows names it), or whose distinguished name is a privileged account, when its security
    descriptor has at least one effective Allow ACE. Empty or deny-only DACLs are ignored.
    A row whose descriptor is missing or unparseable, or whose only Allow ACEs could not be
    settled against an earlier group Deny entry, or a row that is no domain controller and
    whose sAMAccountName was not read with an effective Allow ACE, is returned with Type $null.
    A row with a settled Allow ACE keeps its Type even when another Allow ACE on the same
    descriptor is unsettled; its UnassessedReason ('DenyGroup') says so.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName and, as bytes,
    msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount. A row with the
    distinguished name of one is returned too; its Type names the privileged groups.

    .PARAMETER TrusteeName
    A hashtable from SID to display name, as returned by Get-MtAnssiAdTrusteeName.

    .EXAMPLE
    Get-MtAnssiAdDcResourceDelegation -Row $rows -Controller $controllers

    Returns Name, DistinguishedName, Type, AllowedPrincipals, UnassessedReason and Size for each
    privileged target, and for each object that could not be assessed.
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

        [hashtable] $TrusteeName = @{}
    )

    $typeByDn = Get-MtAnssiAdDelegationTargetType -Controller $Controller `
        -PrivilegedAccount $PrivilegedAccount

    foreach ($item in $Row) {
        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        $type = $typeByDn[[string]$item.DistinguishedName]
        if (-not $type) {
            if ($name -match '^krbtgt(_[0-9]+)?\z') { $type = 'krbtgt account' }
            elseif ($name) { continue }
        }

        $sd = Get-MtAnssiAdResourceDelegationPrincipal `
            -Value $item.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] `
            -TrusteeName $TrusteeName
        if (-not $sd.Parsed) {
            $type = $null
            $reason = if ($sd.Unsettled) { 'DenyGroup' } else { 'Descriptor' }
        } elseif ($sd.Principal.Count -eq 0) {
            if (-not $sd.Unsettled) { continue }
            $type = $null
            $reason = 'DenyGroup'
        } else {
            $reason = if ($sd.Unsettled) { 'DenyGroup' } else { 'Name' }
        }

        [pscustomobject]@{
            Name              = $name
            DistinguishedName = $item.DistinguishedName
            Type              = $type
            AllowedPrincipals = $sd.Principal
            UnassessedReason  = $reason
            Size              = @($item.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] |
                    ForEach-Object { $_.Length } | Measure-Object -Sum).Sum
        }
    }
}

function Get-MtAnssiAdDsHeuristicsFinding {
    <#
    .SYNOPSIS
    Finds the dangerous settings in a dSHeuristics value.

    .DESCRIPTION
    dSHeuristics is a string in which each character is a setting at a fixed position (MS-ADTS
    6.1.1.2.4.1.2). A character that is missing because the string is shorter has the default 0.
    For AttributeAuthorizationOnLDAPAdd and BlockOwnerImplicitRights the effective value is used:
    a character other than 0 to 3 counts as 1.

    The rules and their ANSSI grades come from the checkpoint vuln_dsheuristics_bad. A setting that
    breaks several rules is returned once, with the most severe grade. The result is sorted by
    grade, then by position.

    .PARAMETER DsHeuristics
    The dSHeuristics value. A null or empty value means every setting has its default.

    .EXAMPLE
    Get-MtAnssiAdDsHeuristicsFinding -DsHeuristics '0000002'

    Returns fLDAPBlockAnonOps (grade 2) and the two settings that are not explicitly 1 (grade 4).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $DsHeuristics
    )

    $rules = @(
        @{ Setting = 'fAllowAnonNSPI'; Position = 8; Grade = 1; MustEqual = $false; Value = '0' }
        @{ Setting = 'dwAdminSDExMask'; Position = 16; Grade = 1; MustEqual = $false; Value = '0' }
        @{ Setting = 'fLDAPBlockAnonOps'; Position = 7; Grade = 2; MustEqual = $true; Value = '2' }
        @{ Setting = 'DoNotVerifyUPNAndOrSPNUniqueness'; Position = 21; Grade = 2
            MustEqual = $false; Value = '0' }
        @{ Setting = 'AttributeAuthorizationOnLDAPAdd'; Position = 28; Grade = 2
            MustEqual = $true; Value = '2'; Effective = $true }
        @{ Setting = 'BlockOwnerImplicitRights'; Position = 29; Grade = 2
            MustEqual = $true; Value = '2'; Effective = $true }
        @{ Setting = 'DisableConfidentialAttributeEncryptionRequirements'; Position = 31; Grade = 2
            MustEqual = $false; Value = '0' }
        @{ Setting = 'AttributeAuthorizationOnLDAPAdd'; Position = 28; Grade = 4
            MustEqual = $false; Value = '1'; Effective = $true }
        @{ Setting = 'BlockOwnerImplicitRights'; Position = 29; Grade = 4
            MustEqual = $false; Value = '1'; Effective = $true }
    )

    # Padding with the default 0 gives every missing character its default value.
    $text = [string]$DsHeuristics
    $padded = $text.PadRight(31, '0')
    $findings = foreach ($rule in $rules) {
        $character = [string]$padded[$rule.Position - 1]
        $effective = $character
        if ($rule.Effective -and $character -notin '0', '1', '2', '3') { $effective = '1' }

        if (($effective -eq $rule.Value) -eq $rule.MustEqual) {
            $recommended = $rule.Value
            if ($rule.MustEqual) { $recommended = "not $($rule.Value)" }
            $shown = 'not set'
            if ($rule.Position -le $text.Length) { $shown = $character }
            [PSCustomObject]@{
                Setting     = $rule.Setting
                Position    = $rule.Position
                Value       = $shown
                Recommended = $recommended
                Grade       = $rule.Grade
            }
        }
    }

    return @($findings | Group-Object -Property Setting |
            ForEach-Object { $_.Group | Sort-Object -Property Grade | Select-Object -First 1 } |
            Sort-Object -Property Grade, Position)
}

function Get-MtAnssiAdOperatingSystemSupport {
    <#
    .SYNOPSIS
    Returns the end of support of a Windows operating system.

    .DESCRIPTION
    Matches the operating system text of a computer account against a table of Windows versions
    and returns the version name and the last day on which Microsoft publishes security updates
    for it without a paid Extended Security Updates program. The dates are the end of extended
    support of the Microsoft Lifecycle pages, as calendar dates in US Pacific Time.

    Semi-Annual Channel releases have no year in their name (Windows Server Standard or Windows
    Server Datacenter); the last of them reached its end of servicing on 2022-08-09. Annual
    Channel 23H2 has the name of Windows Server 2022 and is told apart by its build, 25398.

    Returns null when the operating system is empty or is not in the table.

    .PARAMETER OperatingSystem
    The operatingSystem attribute of the computer account, for example Windows Server 2016 Standard.

    .PARAMETER OperatingSystemVersion
    The operatingSystemVersion attribute of the computer account, for example 10.0 (25398).

    .EXAMPLE
    Get-MtAnssiAdOperatingSystemSupport -OperatingSystem 'Windows Server 2012 R2 Standard'

    Returns Name 'Windows Server 2012 R2' and EndOfSupport 2023-10-10.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $OperatingSystem,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $OperatingSystemVersion
    )

    # Source: https://learn.microsoft.com/lifecycle/products/ (extended end date of each product).
    # The R2 rows come first so that the plain version does not match them. The leading commas
    # keep each row an array instead of letting the outer array flatten it. A third item is the
    # name returned when it differs from the text matched.
    $table = @(
        ,@('Windows NT', '2004-12-31')
        ,@('Windows 2000', '2010-07-13')
        ,@('Windows Server 2003', '2015-07-14')
        ,@('Windows Server 2008 R2', '2020-01-14')
        ,@('Windows Server 2008', '2020-01-14')
        ,@('Windows Small Business Server 2011', '2020-01-14')
        ,@('Windows Small Business Server 2008', '2020-01-14')
        ,@('Windows Small Business Server', '2015-07-14')
        ,@('Windows Server 2012 R2', '2023-10-10')
        ,@('Windows Server 2012', '2023-10-10')
        ,@('Windows Server 2016', '2027-01-12')
        ,@('Windows Server 2019', '2029-01-09')
        ,@('Windows Server 2022', '2031-10-14')
        ,@('Windows Server 2025', '2034-11-14')
        # https://learn.microsoft.com/lifecycle/announcements/windows-server-20h2-retiring
        ,@('Windows Server Standard', '2022-08-09', 'Windows Server Semi-Annual Channel')
        ,@('Windows Server Datacenter', '2022-08-09', 'Windows Server Semi-Annual Channel')
    )
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture

    # Annual Channel 23H2 ended on 2025-10-24:
    # https://learn.microsoft.com/lifecycle/end-of-support/end-of-support-2025
    # Its build number comes from third-party code: Microsoft lists only the display version.
    if ($OperatingSystemVersion -match '(?<!\d)25398(?!\d)') {
        return [PSCustomObject]@{
            Name         = 'Windows Server Annual Channel 23H2'
            EndOfSupport = [datetime]::ParseExact('2025-10-24', 'yyyy-MM-dd', $invariant)
        }
    }

    # Older versions store the trademark, as in "Windows Server(R) 2008 Standard".
    $trademarks = '\(R\)|{0}|{1}' -f [char]0x00AE, [char]0x2122
    $text = $OperatingSystem -replace $trademarks, ''
    $text = ($text -replace '\s+', ' ').Trim()

    foreach ($row in $table) {
        if ($text -match ('^' + [regex]::Escape($row[0]))) {
            $name = $row[0]
            if ($row.Count -gt 2) { $name = $row[2] }
            return [PSCustomObject]@{
                Name         = $name
                EndOfSupport = [datetime]::ParseExact($row[1], 'yyyy-MM-dd', $invariant)
            }
        }
    }

    return $null
}

function Get-MtAnssiAdObsoleteDomainController {
    <#
    .SYNOPSIS
    Finds the domain controllers whose operating system is past its end of support.

    .DESCRIPTION
    Looks up the operating system and its version of each domain controller computer account in
    the table of Get-MtAnssiAdOperatingSystemSupport. A controller is obsolete when the end of
    support of its version is before Today. A controller whose operating system is empty or not in
    the table is only counted in UnknownCount.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Today
    The date to compare the end of support with.

    .EXAMPLE
    Get-MtAnssiAdObsoleteDomainController -Controller $list -Today (Get-Date).Date

    Returns the obsolete controllers in Obsolete, each with the DistinguishedName of its computer
    account, and the number of unrecognized ones in UnknownCount.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [datetime] $Today
    )

    $obsolete = [System.Collections.Generic.List[object]]::new()
    $unknownCount = 0

    foreach ($item in $Controller) {
        $operatingSystem = [string]$item.Computer.OperatingSystem
        $support = Get-MtAnssiAdOperatingSystemSupport -OperatingSystem $operatingSystem `
            -OperatingSystemVersion ([string]$item.Computer.OperatingSystemVersion)
        if ($null -eq $support) {
            $unknownCount++
        } elseif ($support.EndOfSupport -lt $Today) {
            $obsolete.Add([PSCustomObject]@{
                    DistinguishedName = $item.Computer.DistinguishedName
                    Name              = $item.Computer.Name
                    Type              = $item.Type
                    OperatingSystem   = $operatingSystem
                    EndOfSupport      = $support.EndOfSupport
                })
        }
    }

    return [PSCustomObject]@{
        Obsolete     = $obsolete.ToArray()
        UnknownCount = $unknownCount
    }
}

function Get-MtAnssiAdReadController {
    <#
    .SYNOPSIS
    Returns the domain controllers with what Maester or the pack read of their accounts.

    .DESCRIPTION
    Maester and the pack can read as different identities. The flags and the managedBy attribute
    come from Maester when it has a value, and otherwise from the pack's read. A controller that
    only the sites showed to Maester (Get-MtAnssiAdUnseenController) gets its row from the pack's
    read alone. Returns the same objects as Get-MtAnssiAdDomainController.

    .PARAMETER Object
    The objects that the pack read, with the attributes userAccountControl and managedBy.

    .PARAMETER Computer
    The computer accounts of the controllers that Maester returned.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdReadController -Object $read.Object -Computer $accounts -DomainController $entries

    Returns the controllers to judge.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    $known = @{}
    foreach ($item in $Computer) { $known[[string]$item.DistinguishedName] = $item }
    $account = foreach ($item in $Object) {
        $own = $known[[string]$item.DistinguishedName]
        if ($null -eq $item.Attribute) { $own; continue }
        $flags = @($own.UserAccountControl, @($item.Attribute['userAccountControl'])[0])
        $manager = @($own.ManagedBy, @($item.Attribute['managedBy'])[0])
        [PSCustomObject]@{
            DistinguishedName  = $item.DistinguishedName
            Name               = $item.Name
            UserAccountControl = $flags.Where({ $_ }, 'First')[0]
            PrimaryGroupId     = $own.PrimaryGroupId
            ManagedBy          = [string]$manager.Where({ $_ }, 'First')[0]
        }
    }
    Get-MtAnssiAdDomainController -Computer @($account | Where-Object { $_ }) `
        -DomainController $DomainController
}

function Get-MtAnssiAdUnseenController {
    <#
    .SYNOPSIS
    Lists the domain controllers that the sites show but whose computer account was not returned.

    .DESCRIPTION
    The sites of the Configuration partition hold an entry for each domain controller of the
    forest, which names its computer account (serverReference). When the account is hidden from
    the identity that read, only this entry shows that the domain controller exists: a check that
    goes through the accounts would leave it out without a word.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER DomainDn
    The distinguished name of the domain root. Domain controllers of other domains are left out.

    .PARAMETER WritableOnly
    Leave out the read-only domain controllers, which are not members of a privileged group.

    .EXAMPLE
    Get-MtAnssiAdUnseenController -State $adState -DomainDn 'DC=contoso,DC=com'

    Returns the distinguished names of these computer accounts.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [switch] $WritableOnly
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $found = Get-MtAnssiAdDomainController -Computer $State.Computers `
        -DomainController $State.DomainControllers
    foreach ($item in $found) { $null = $seen.Add([string]$item.DistinguishedName) }
    foreach ($entry in $State.DomainControllers) {
        if ($WritableOnly -and $entry.IsReadOnly -eq $true) { continue }
        $dn = [string]$entry.ServerReference
        $isHere = Test-MtAnssiAdDnInDomain -DistinguishedName $dn -DomainDn $DomainDn
        if ($isHere -and $seen.Add($dn)) { $dn }
    }
}

function Resolve-MtAnssiAdEntraKerberosController {
    <#
    .SYNOPSIS
    Takes the Microsoft Entra Kerberos server object out of a list of domain controllers.

    .DESCRIPTION
    Microsoft Entra Kerberos creates CN=AzureADKerberos,OU=Domain Controllers: a computer object
    that looks like a read-only domain controller and stands for no server (it never logs on, has
    no operating system, no SYSVOL and no entry in the sites). It is recognized by SID, never by
    name, which a rogue controller can bear.

    An account is a candidate only when it is read-only, its userAccountControl was read and has
    PARTIAL_SECRETS_ACCOUNT, and no domain controller entry of the sites points to it. A domain
    without a candidate, or whose only controllers are candidates, makes no search and keeps all
    its controllers. Otherwise the connection point of the Entra Kerberos server is read
    (Get-MtAnssiAdEntraKerberosSid) and a candidate is left out only when its SID is the one the
    connection point names. When the point cannot be read, or the domain SID or the SID of a
    candidate is not known, nothing is left out and Undetermined names the candidates.

    Returns Controller (the controllers to judge), Entra (the object left out, or $null) and
    Undetermined (the names of candidates that could not be told apart, with Reason).

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER State
    The state returned by Get-MtADDomainState: the Domain and ProtocolEvidence properties are used.

    .EXAMPLE
    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState

    Returns the controllers without the Entra Kerberos object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [object] $State
    )

    $all = @($Controller)
    $result = [pscustomobject]@{
        Controller = $all; Entra = $null; Undetermined = @(); Reason = ''
    }
    $candidates = @($all | Where-Object {
            $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $_.Computer.UserAccountControl
            $_.Type -eq 'ReadOnly' -and -not $_.EntryType -and ($flags -band 0x04000000) -ne 0
        })
    if ($candidates.Count -in 0, $all.Count) { return $result }

    $names = @($candidates | ForEach-Object { [string]$_.Computer.Name })
    $domainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
    $domainDn = [string]$State.ProtocolEvidence.DefaultNamingContext
    $point = Get-MtAnssiAdEntraKerberosSid -Evidence $State.ProtocolEvidence `
        -DomainDn $domainDn -DomainSid $domainSid
    if ($point.Status -eq 'Failed') {
        $result.Undetermined = $names
        $result.Reason = $point.Reason
        return $result
    }
    if ($point.Status -eq 'NotRecognized') { return $result }

    $match = @($candidates | Where-Object {
            (ConvertFrom-MtAnssiAdSidValue -Value $_.Computer.Sid) -ieq $point.Sid
        })
    $other = $candidates
    if ($match.Count -eq 1) {
        $result.Entra = $match[0]
        $result.Controller = @($all | Where-Object { $_ -ne $match[0] })
        $other = @($candidates | Where-Object { $_ -ne $match[0] })
    }
    $unread = @($other | Where-Object { -not (ConvertFrom-MtAnssiAdSidValue `
                    -Value $_.Computer.Sid) })
    if ($unread.Count -gt 0) {
        $result.Undetermined = @($unread | ForEach-Object { [string]$_.Computer.Name })
        $result.Reason = 'the SID of the account was not read'
    }
    return $result
}

function Select-MtAnssiAdUnlinkedController {
    <#
    .SYNOPSIS
    Returns the domain controller entries of the sites that name no computer account.

    .DESCRIPTION
    Not even the domain of such a domain controller is known, so it may be a read-only one of the
    domain that is checked. Returns the entries in the form of Select-MtAnssiAdUncollectedRodc,
    with the distinguished name of the entry as the name.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Select-MtAnssiAdUnlinkedController -DomainController $adState.DomainControllers

    Returns the entries without serverReference.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    foreach ($entry in $DomainController | Where-Object { -not $_.ServerReference }) {
        $dn = [string]$entry.DistinguishedName
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $dn }
        }
    }
}
