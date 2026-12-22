function Get-MtAnssiAdSeverity {
    <#
    .SYNOPSIS
    Converts ANSSI grades to a Maester severity.

    .DESCRIPTION
    ANSSI rates a finding from grade 1 (most severe) to grade 4. Some findings can be rated at
    several grades depending on what is found. When several grades are given, the most severe one,
    that is the lowest number, decides the severity.

    The severities are 1 Critical, 2 High, 3 Medium and 4 Low.

    .PARAMETER Grade
    One or more ANSSI grades, from 1 to 4.

    .EXAMPLE
    Get-MtAnssiAdSeverity -Grade 3, 4

    Returns Medium, the severity of the most severe grade.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateRange(1, 4)]
        [int[]] $Grade
    )

    $severityByGrade = @{ 1 = 'Critical'; 2 = 'High'; 3 = 'Medium'; 4 = 'Low' }
    $worstGrade = ($Grade | Measure-Object -Minimum).Minimum
    Write-Verbose "Most severe ANSSI grade: $worstGrade"

    return $severityByGrade[[int]$worstGrade]
}

function Get-MtAnssiAdVerdictGap {
    <#
    .SYNOPSIS
    Returns the sentences that keep a check of permissions from passing.

    .DESCRIPTION
    One sentence for the rights that may be legitimate, one for the objects that were not
    assessed, one when there is no object although the check needs one, and those of the caller.

    .PARAMETER Possible
    The number of rights that may be legitimate.

    .PARAMETER Object
    The objects of the check, with DistinguishedName and Problem.

    .PARAMETER Gap
    The sentences of the caller, escaped for markdown.

    .PARAMETER Scope
    What the objects are, in the plural.

    .PARAMETER AllowNone
    The domain may have no such object.

    .EXAMPLE
    Get-MtAnssiAdVerdictGap -Possible 0 -Object $objects -Scope 'schema objects'

    Returns nothing when every object was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [int] $Possible,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Gap = @(),
        [Parameter(Mandatory)] [string] $Scope,
        [switch] $AllowNone
    )

    @(
        if ($Possible -gt 0) {
            "$Possible rights are held by principals that are not known to be privileged but may " +
            'be legitimate; the last table gives the reason for each.'
        }
        Format-MtAnssiAdUnreadObjectNote -Object $Object -Scope $Scope
        if ($Object.Count -eq 0 -and -not $AllowNone) {
            "No $Scope were found by the identity that read."
        }
        $Gap
    ) | Where-Object { $_ }
}

function Write-MtAnssiAdDcCryptoVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-040 and returns its verdict.

    .DESCRIPTION
    Fails when a domain controller of Get-MtAnssiAdDcCryptoFinding has a finding, with a table
    and the severity of the most severe grade found. Otherwise skips when some controllers could
    not be fully assessed, and passes when all were.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdDcCryptoFinding.

    .PARAMETER ReadNote
    The sentence that says how the pack read the attributes.

    .PARAMETER Severity
    The severity to report when the test passes: the most severe the test can raise.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    Write-MtAnssiAdDcCryptoVerdict -Controller $all -ReadNote $note -Severity 'High' -State $s

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [Parameter(Mandatory)]
        [string] $Severity,

        [Parameter(Mandatory)]
        [object] $State
    )

    $findings = @($Controller | Where-Object { $null -ne $_.Grade })
    $unassessed = @($Controller | Where-Object { -not $_.Assessed }).Count
    $unassessedText = "$unassessed of $($Controller.Count) domain controllers could not be fully " +
    'assessed: their account was not returned by the read, or its encryption types or ' +
    'userAccountControl were not read.'
    Write-Verbose "Domain controllers: $($Controller.Count), findings: $($findings.Count)"

    if ($findings.Count -eq 0 -and $unassessed -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$unassessedText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        return Write-MtAnssiAdListPass -State $State -Severity $Severity -Result (
            "All $($Controller.Count) domain controllers support only AES for Kerberos. $ReadNote")
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Grade, Name) `
        -Column ([ordered]@{
            'Domain controller' = { $_.Name }
            'Type'              = { $_.Type }
            'Encryption types'  = { ConvertTo-MtAnssiAdEncryptionTypeText $_.Types }
            'Findings'          = { $_.Condition }
            'Severity'          = { Get-MtAnssiAdSeverity -Grade $_.Grade }
        })
    $worst = Get-MtAnssiAdSeverity -Grade @($findings | ForEach-Object { $_.Grade })
    $listNote = Get-MtAnssiAdListObjectNote -State $State
    $note = if ($unassessed -gt 0) { " $unassessedText" } else { '' }
    Add-MtTestResultDetail -Severity $worst -Result (
        "$($findings.Count) of $($Controller.Count) domain controllers support a weak Kerberos " +
        'encryption algorithm. DES is obsolete, a controller without AES cannot use modern ' +
        "tickets, and RC4 weakens the keys it protects.$note $ReadNote $listNote`n`n$table")
    return $false
}

function Write-MtAnssiAdDeniedGroupVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-068 and returns its verdict.

    .DESCRIPTION
    Passes when no default member is missing and those of the forest root domain were checked.
    Fails, with a table of the members not found, when at least one is missing for certain.
    Otherwise skips: each of them may be a member that was not read.

    .PARAMETER Fact
    The result of Get-MtAnssiAdDeniedGroupFact.

    .PARAMETER RootGap
    The sentence that says why Schema Admins and Enterprise Admins were not checked, or empty.

    .PARAMETER ReadNote
    The sentences that say how the group was read and what is missing.

    .PARAMETER IsPartial
    The group does not list every member to the identity, so any of them may be hidden.

    .EXAMPLE
    Write-MtAnssiAdDeniedGroupVerdict -Fact $fact -RootGap $scope.Gap -ReadNote $read.Note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Fact,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $RootGap,
        [Parameter(Mandatory)] [string] $ReadNote,
        [switch] $IsPartial
    )

    $missing = @($Fact.Missing)
    $note = "$RootGap$ReadNote"
    Write-Verbose "Missing default members: $($missing.Count), certain: $($Fact.CertainCount)"

    if ($missing.Count -eq 0 -and $RootGap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "The group holds the default members of the domain. $note")
        return $null
    }
    if ($missing.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The Denied RODC Password Replication Group holds all the default members. $note")
        return $true
    }
    $names = Get-MtSafeMarkdown (@($missing.Name) -join ', ')
    if ($Fact.CertainCount -eq 0 -or $IsPartial) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "These default members were not found among the members read: $names. They may be " +
            "among the members that could not be read. $note")
        return $null
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $missing -Column ([ordered]@{
            'Default member not found' = { $_.Name }
            'SID'                      = { $_.Sid }
        })
    $gap = "$($missing.Count) default members."
    if ($Fact.CertainCount -lt $missing.Count) {
        $gap = "default members, at least $($Fact.CertainCount); the members " +
        'listed may include members whose SID could not be read.'
    }
    Add-MtTestResultDetail -Result (
        "The Denied RODC Password Replication Group is missing $gap Read-only domain " +
        "controllers may cache their passwords. $note`n`n$table")
    return $false
}

function Write-MtAnssiAdKrbtgtVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-069 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdRodcKrbtgt is an orphan, with a table of the orphans.
    Otherwise skips when Gap is set, since an account could then be an orphan, and passes when it
    is empty.

    .PARAMETER Account
    The krbtgt_ accounts of Read-MtAnssiAdRodcKrbtgt.

    .PARAMETER ReadNote
    The sentences that say which source missed an account, and how the pack read.

    .PARAMETER Gap
    The sentences that keep the check from passing (Format-MtAnssiAdKrbtgtGap and
    Get-MtAnssiAdListObjectGap), or empty. They are named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdKrbtgtVerdict -Account $accounts -ReadNote $note -Gap $gap

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $orphans = @($Account | Where-Object { $_.IsOrphan })
    Write-Verbose "RODC krbtgt accounts: $($Account.Count), orphans: $($orphans.Count)"
    $tail = "$Gap $ReadNote".Trim()

    if ($orphans.Count -eq 0 -and $Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($orphans.Count -eq 0) {
        $text = "All $($Account.Count) krbtgt_ accounts are linked to a read-only domain " +
        'controller.'
        if ($Account.Count -eq 0) {
            $text = "Maester and the pack's own search found no krbtgt_ account of a read-only " +
            'domain controller.'
        }
        Add-MtTestResultDetail -Result (
            "$text One that neither Maester nor the pack can read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($orphans | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'           = { $_.Name }
            'Enabled'           = { if ($null -eq $_.Enabled) { 'Not read' } else { $_.Enabled } }
            'Created'           = { Format-MtAnssiAdDate $_.Created -NullText 'Not read' }
            'Password last set' = {
                Format-MtAnssiAdDate $_.PasswordLastSet -NullText 'Never or not read'
            }
            'Linked by'         = { $_.Holder -join '; ' }
        })
    Add-MtTestResultDetail -Result (
        "$($orphans.Count) of $($Account.Count) krbtgt_ accounts are not linked to a read-only " +
        'domain controller. They are left over from read-only domain controllers that were ' +
        'removed and can be deleted after a check. An account named under Linked by is not a ' +
        "read-only domain controller: its link is wrong or forged. $tail`n`n$table")
    return $false
}

function Write-MtAnssiAdNeverRevealVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-065 and returns its verdict.

    .DESCRIPTION
    Fails when a read-only domain controller of Get-MtAnssiAdRodcNeverRevealGap was read and
    lacks a required group, with a table, and names the required groups that were not found
    among the collected groups, also for an RODC with a gap. Otherwise skips when an RODC was not
    returned by the read, a required group was not found or Gap is set, and passes when every RODC
    was assessed.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdRodcNeverRevealGap.

    .PARAMETER ReadNote
    The sentence that says how the pack read the lists.

    .PARAMETER Gap
    The sentence of Get-MtAnssiAdListObjectGap that keeps the check from passing, or empty: an RODC
    may then be hidden. It is named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdNeverRevealVerdict -Controller $gaps -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $findings = @($Controller | Where-Object { $_.Read -and $_.Missing.Count -gt 0 })
    $unassessed = @($Controller | Where-Object { -not $_.Read -or $_.Unknown.Count -gt 0 })
    $unassessedText = Format-MtAnssiAdNeverRevealUnassessed -Unassessed $unassessed.Count `
        -Total $Controller.Count -Unread @($Controller | Where-Object { -not $_.Read }).Count `
        -Unknown @($Controller | ForEach-Object { $_.Unknown })
    Write-Verbose "RODCs: $($Controller.Count), with a gap: $($findings.Count)"

    $open = @(if ($unassessed.Count -gt 0) { $unassessedText }; if ($Gap) { $Gap }) -join ' '
    $tail = "$open $ReadNote".Trim()

    if ($findings.Count -eq 0 -and $open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The never-reveal lists of all $($Controller.Count) read-only domain controllers " +
            "hold the default privileged groups. An RODC that neither Maester nor the pack can " +
            "read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Read-only domain controller' = { $_.Name }
            'Missing from the list'       = { $_.Missing -join ', ' }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Controller.Count) read-only domain controllers do not deny " +
        'secret caching to all the default privileged groups. Members of a missing group can ' +
        "have their password cached on the RODC. $tail`n`n$table")
    return $false
}

function Write-MtAnssiAdNoDnsAdminsVerdict {
    <#
    .SYNOPSIS
    Writes the verdict on DnsAdmins when neither Maester nor the pack found a group of that name.

    .DESCRIPTION
    The DNS service creates both the group and the MicrosoftDNS container below CN=System. When
    the container is not found either, no Microsoft DNS service was set up in the domain and the
    test passes. When the container is there, the group must be too: it is hidden or was
    renamed, and the test is skipped, as it is when the container cannot be read, Gap is set or
    List Object mode can hide the group (Get-MtAnssiAdListObjectGap).

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER Gap
    Why the group could not be looked for (Get-MtAnssiAdDnsAdminsMember), or empty.

    .EXAMPLE
    return Write-MtAnssiAdNoDnsAdminsVerdict -State $adState -DomainDn $domainDn

    Writes the result and returns $true or $null.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $read = Read-MtAnssiAdPermission -State $State -Subject 'The MicrosoftDNS container' `
        -DistinguishedName "CN=MicrosoftDNS,CN=System,$DomainDn"
    $reason = $read.Reason
    if (-not $reason -and $read.Object[0].Problem -notlike 'Not found*') {
        $reason = 'The group DnsAdmins was not found, although the DNS service has its ' +
        "container in the domain: the group is hidden or was renamed. $($read.Note)"
    }
    $reason = "$reason $Gap".Trim()
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    if (-not $reason) { $reason = $listObject.Gap }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade 1) -Result (
        'The domain has no group named DnsAdmins, and no MicrosoftDNS container of the DNS ' +
        'service was found, so it has no Microsoft DNS service, unless both are hidden from ' +
        "the identity that read. $($read.Note) $($listObject.Note)".Trim())
    return $true
}

function Write-MtAnssiAdNoFindingVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check that found nothing: a pass, or a skip when something is missing.

    .DESCRIPTION
    Without a gap, the check passes with the text. With one, something that the verdict needs was
    not assessed: the check is skipped with the same text, which must hold the gap.

    .PARAMETER Text
    The result, as markdown.

    .PARAMETER Gap
    What was not assessed. Empty when everything was.

    .EXAMPLE
    return Write-MtAnssiAdNoFindingVerdict -Text "No group loops. $gap" -Gap $gap

    Returns $true, or nothing when $gap is not empty, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $Text,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Gap
    )

    if ($Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $Text
        return $null
    }
    Add-MtTestResultDetail -Result $Text
    return $true
}

function Write-MtAnssiAdPermissionVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of permissions and returns its verdict.

    .DESCRIPTION
    The same rules for every check of permissions:

    - A right of an untrusted principal is a finding, and the test fails, whatever else was not
      read. A right that may be legitimate (Get-MtAnssiAdRightDoubt) is not: it is listed in a
      table of its own with the reason, and the test does not pass.
    - Without a finding, the test is skipped when a right may be legitimate, an object was not
      assessed or only in part (Problem), the caller gives a gap, or there is no object at all,
      unless AllowNone says that a domain may have none. The reason gives numbers and names.
    - It passes only otherwise. An incomplete list of privileged accounts alone does not prevent
      it: it can add a right but never hide one. A check that takes its objects or rows from the
      list must pass Context.ListGap, or a narrower gap, in Gap.

    Returns $false, $null or $true.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdAceControl, which a caller may mark (Get-MtAnssiAdRightDoubt).

    .PARAMETER Object
    The objects of the check, with DistinguishedName and Problem.

    .PARAMETER Gap
    Other sentences about what was not read, escaped for markdown.

    .PARAMETER ReadNote
    The sentence that says how and as whom the objects were read.

    .PARAMETER Grade
    The ANSSI levels of the check, for the severity of a pass.

    .PARAMETER Text
    Scope (what the objects are, in the plural), Risk (what a finding means) and, when the
    common sentence does not fit, Pass (the sentence of a pass).

    .PARAMETER AllowNone
    The domain may have no such object: none is then not a reason to skip.

    .EXAMPLE
    Write-MtAnssiAdPermissionVerdict -Context $context -Finding $rows -Object $objects `
        -ReadNote $note -Grade 1, 2 -Text @{ Scope = 'schema objects'; Risk = '...' }

    Writes the result and returns the verdict.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Finding,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [AllowEmptyCollection()] [string[]] $Gap = @(),
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ReadNote,
        [Parameter(Mandatory)] [int[]] $Grade,
        [Parameter(Mandatory)] [hashtable] $Text,
        [switch] $AllowNone
    )

    $certain = [System.Collections.Generic.List[object]]::new()
    $possible = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $Finding) {
        $why = Get-MtAnssiAdRightDoubt -Context $Context -Row $row
        if ($why) { $possible.Add([pscustomobject]@{ Entry = $row; Why = $why }) }
        else { $certain.Add($row) }
    }
    $open = Get-MtAnssiAdVerdictGap -Possible $possible.Count -Object $Object -Gap $Gap `
        -Scope $Text.Scope -AllowNone:$AllowNone
    $tail = Join-MtAnssiAdNote -Evidence $Context.Evidence -Note @(
        $open; $Context.BroadNote; $Context.RootLookupNote; $ReadNote; $Context.Privileged.ReadNote)
    $list = ''
    if ($possible.Count -gt 0) {
        $list = "`n`n" + (Format-MtAnssiAdPossibleRight -Row $possible `
                -Principal $Context.Principal)
    }

    if ($certain.Count -gt 0) {
        $table = Format-MtAnssiAdAceControlTable -Row $certain -Principal $Context.Principal
        $header = "**$($certain.Count) non-privileged permission(s) found** on $($Text.Scope). " +
        "$($Text.Risk)"
        $body = (@($header, $table, $tail) | Where-Object { $_ }) -join "`n`n"
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade @($certain.Level)) `
            -Result "$body$list"
        return $false
    }
    if ($open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$tail$list"
        return $null
    }
    $common = 'No non-privileged principals hold dangerous permissions on the ' +
    "$($Object.Count) $($Text.Scope) checked."
    $pass = @($Text.Pass, $common).Where({ $_ }, 'First')[0]
    $result = (@($pass, $tail) | Where-Object { $_ }) -join ' '
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade $Grade) -Result $result
    return $true
}

function Write-MtAnssiAdPrivilegedVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of the privileged accounts and returns its verdict.

    .DESCRIPTION
    Fails when there is a finding, with a table of the accounts: Account, Type, Enabled, the
    columns of the check, and the privileged groups that reach the account. Otherwise skips when
    some accounts could not be assessed or the list of privileged accounts may be incomplete
    (Format-MtAnssiAdUnresolvedNote), and passes when neither is the case. Every result ends
    with the note of the pack's read, and SearchNote.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Finding
    The privileged accounts that break the rule.

    .PARAMETER Unassessed
    The number of accounts in scope whose value was not read.

    .PARAMETER Total
    The number of accounts in scope.

    .PARAMETER Text
    A hashtable with Scope (such as 'privileged accounts'), Unread (why an account could not be
    assessed), Pass and Fail (the sentences of the verdict) and, optional, Skip (a sentence to
    start the reason with when the test is skipped).

    .PARAMETER Column
    The columns of the check, as for ConvertTo-MtAnssiAdMarkdownTable.

    .PARAMETER Severity
    Optional Maester severity for the test result ('Critical', 'High', 'Medium', 'Low', 'Info').

    .PARAMETER LeadTable
    Optional markdown table shown before the findings table of a failure.

    .EXAMPLE
    Write-MtAnssiAdPrivilegedVerdict -Privileged $p -Finding $f -Unassessed 0 -Total 3 `
        -Text $text -Column $column

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Finding,
        [Parameter(Mandatory)] [int] $Unassessed,
        [Parameter(Mandatory)] [int] $Total,
        [Parameter(Mandatory)] [hashtable] $Text,
        [System.Collections.IDictionary] $Column = [ordered]@{},
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info', '')]
        [string] $Severity = '',
        [AllowEmptyString()] [string] $LeadTable = ''
    )

    $gaps = [System.Collections.Generic.List[string]]::new()
    if ($Unassessed -gt 0) {
        $gaps.Add("$Unassessed of $Total $($Text.Scope) could not be assessed: $($Text.Unread).")
    }
    $note = Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
    if ($note) { $gaps.Add($note) }
    $gaps.Add("$($Privileged.ReadNote) $($Privileged.SearchNote)".Trim())
    $tail = $gaps -join ' '

    if ($Finding.Count -eq 0 -and $gaps.Count -gt 1) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($Text.Skip) $tail".Trim())
        return $null
    }
    $severityParam = @{}
    if ($Severity) { $severityParam['Severity'] = $Severity }
    if ($Finding.Count -eq 0) {
        Add-MtTestResultDetail @severityParam -Result "$($Text.Pass) $tail"
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($Finding | Sort-Object -Property { $_.Item.SamAccountName }) `
        -Column (Get-MtAnssiAdPrivilegedColumn -Column $Column)
    $lead = if ($LeadTable) { "$LeadTable`n`n" } else { '' }
    Add-MtTestResultDetail @severityParam -Result "$($Text.Fail) $tail`n`n$lead$table"
    return $false
}

function Write-MtAnssiAdResourceDelegationVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-009 and returns its verdict.

    .DESCRIPTION
    Fails when Read-MtAnssiAdResourceDelegation found a domain controller, a krbtgt account or
    another privileged account, with a table, and gives the number of objects whose account name
    was not read. Otherwise skips when there are such objects, since one of them could be a
    krbtgt account, or when another object could belong to a privileged account the pack does
    not know (TargetGap, which ReadNote states). Passes when neither is the case, and says that the
    domain controllers of other domains were not read.

    .PARAMETER Read
    The object returned by Read-MtAnssiAdResourceDelegation, without a Reason.

    .EXAMPLE
    Write-MtAnssiAdResourceDelegationVerdict -Read $read

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Read
    )

    $findings = @($Read.Account | Where-Object { $_.Type })
    $unassessedItems = @($Read.Account | Where-Object { -not $_.Type })
    $unassessed = $unassessedItems.Count
    $note = $Read.ReadNote
    $extraGap = @($Read.ListObjectGap | Where-Object { $_ } |
            Where-Object { -not $note.Contains($_) }) -join ' '
    $note = @($extraGap, $note | Where-Object { $_ }) -join ' '
    if ($unassessed -gt 0) {
        $why = @{
            'Name'       = 'their account name was not read, so one of them could be a krbtgt ' +
            'account'
            'Descriptor' = 'their security descriptor could not be parsed'
            'DenyGroup'  = 'an earlier deny entry for a group may cancel an allowed account, ' +
            'and whether that account belongs to the group was not assessed'
        }
        $reasons = @($unassessedItems.UnassessedReason | Select-Object -Unique)
        $detail = @($reasons | ForEach-Object { $why[$_] } | Where-Object { $_ }) -join ' or '
        if (-not $detail) { $detail = $why['Name'] }
        $note = "$unassessed of $($Read.RowCount) objects with " +
        "msDS-AllowedToActOnBehalfOfOtherIdentity could not be assessed: $detail. $note"
    }
    $partial = @($findings | Where-Object { $_.UnassessedReason -eq 'DenyGroup' })
    if ($partial.Count -gt 0) {
        $note = "$note An earlier deny entry for a group may cancel an allowed account on " +
        'the same descriptor, and whether that account belongs to the group was not assessed.'
    }
    Write-Verbose "Privileged accounts with resource-based delegation: $($findings.Count)"

    if ($findings.Count -eq 0 -and ($unassessed -gt 0 -or $Read.TargetGap -or
            $Read.ListObjectGap)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $note
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $($Read.ControllerCount) domain controllers, nor a krbtgt account, nor " +
            "another privileged account, allows resource-based constrained delegation. " +
            "If the forest has other domains, their domain controllers were not read: run the " +
            "pack there. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Type, Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Type'                    = { $_.Type }
            'Allowed principals'      = { $_.AllowedPrincipals -join ', ' }
            'Descriptor size (bytes)' = { $_.Size }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) privileged accounts allow resource-based constrained delegation. " +
        'The accounts their descriptor allows can obtain tickets to them on behalf of any user ' +
        "and take over the domain. $note`n`n$table")
    return $false
}

function Write-MtAnssiAdRevealVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-066 and returns its verdict.

    .DESCRIPTION
    Fails when a read-only domain controller of Get-MtAnssiAdRodcRevealRisk was read and its
    reveal list holds an entry with a RID below 1000, with a table, and gives the number of
    RODCs that could not be fully assessed, an RODC with a finding included. Otherwise skips when
    an RODC was not returned by the read, returned an empty list, or has an entry that could not
    be resolved, or when Gap is set, and passes when every RODC was assessed.

    .PARAMETER Controller
    The objects returned by Get-MtAnssiAdRodcRevealRisk.

    .PARAMETER ReadNote
    The sentence that says how the pack read the lists.

    .PARAMETER Gap
    The sentence of Get-MtAnssiAdListObjectGap that keeps the check from passing, or empty: an RODC
    may then be hidden. It is named with a finding too.

    .EXAMPLE
    Write-MtAnssiAdRevealVerdict -Controller $risks -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [Parameter(Mandatory)]
        [string] $ReadNote,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $findings = @($Controller | Where-Object { $_.Risky.Count -gt 0 })
    $unassessed = @($Controller | Where-Object {
            -not $_.Read -or $_.Empty -or $_.Unresolved -gt 0 })
    $unread = @($Controller | Where-Object { -not $_.Read }).Count
    $unresolved = [int]($Controller | Measure-Object -Property Unresolved -Sum).Sum
    $empty = @($Controller | Where-Object { $_.Empty }).Count
    $gapText = Format-MtAnssiAdRevealGap -Unread $unread -Empty $empty -Unresolved $unresolved
    $unassessedText = "$($unassessed.Count) of $($Controller.Count) read-only domain " +
    "controllers could not be fully assessed. $gapText"
    Write-Verbose "RODCs: $($Controller.Count), with a privileged entry: $($findings.Count)"

    $open = @(if ($unassessed.Count -gt 0) { $unassessedText }; if ($Gap) { $Gap }) -join ' '
    $tail = "$open $ReadNote".Trim()

    if ($findings.Count -eq 0 -and $open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $tail
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The reveal lists of all $($Controller.Count) read-only domain controllers hold no " +
            'account or group with a RID below 1000, apart from the Allowed RODC Password ' +
            "Replication Group of the domain (RID 571), which is accepted. An RODC that neither " +
            "Maester nor the pack can read would go unnoticed. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Read-only domain controller' = { $_.Name }
            'Privileged entries'          = { $_.Risky -join ', ' }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Controller.Count) read-only domain controllers may cache the " +
        "password of a built-in, usually privileged, account or group. $tail`n`n$table")
    return $false
}

function Write-MtAnssiAdServiceAesVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-057 and returns its verdict.

    .DESCRIPTION
    Fails when an account of Get-MtAnssiAdServiceAccountAesSupport does not declare AES, with a
    table of those accounts. Otherwise skips when some values are not a number or Gap is not
    empty, and passes when every account declares AES or there is no service account.

    .PARAMETER Account
    The objects returned by Get-MtAnssiAdServiceAccountAesSupport.

    .PARAMETER Gap
    What else was not assessed, as text for the result. It must keep the test from passing.

    .PARAMETER ReadNote
    The sentence that says how the pack read the accounts.

    .EXAMPLE
    Write-MtAnssiAdServiceAesVerdict -Account $accounts -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [string] $Gap = '',

        [Parameter(Mandatory)]
        [string] $ReadNote
    )

    $findings = @($Account | Where-Object { $_.SupportsAes -eq $false })
    $unassessed = @($Account | Where-Object { $null -eq $_.SupportsAes }).Count
    $gapText = $Gap.Trim()
    if ($unassessed -gt 0) {
        $gapText = ("$unassessed of $($Account.Count) service accounts could not be assessed: " +
            "their msDS-SupportedEncryptionTypes value is not a number. $gapText").Trim()
    }
    Write-Verbose "Service accounts: $($Account.Count), without AES: $($findings.Count)"

    if ($findings.Count -eq 0 -and $gapText) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$gapText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        $text = "All $($Account.Count) user accounts with a service principal name declare " +
        'support for Kerberos AES encryption.'
        if ($Account.Count -eq 0) {
            $text = 'No user account other than the krbtgt accounts of the key distribution ' +
            'center has a service principal name.'
        }
        Add-MtTestResultDetail -Result "$text $ReadNote"
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Enabled'                 = { $_.Enabled }
            'Service principal names' = { $_.ServicePrincipalName -join ', ' }
            'Encryption types'        = { ConvertTo-MtAnssiAdEncryptionTypeText $_.Types }
        })
    $note = if ($gapText) { " $gapText" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) of $($Account.Count) user accounts with a service principal name do " +
        'not declare support for Kerberos AES encryption. The tickets issued to their services ' +
        'may use RC4, which exposes the password of the account to offline cracking.' +
        "$note $ReadNote`n`n$table")
    return $false
}

function Write-MtAnssiAdSysvolVerdict {
    <#
    .SYNOPSIS
    Writes the result of the SYSVOL replication test and returns its verdict.

    .DESCRIPTION
    Fails when a domain controller has no SYSVOL subscription of the DFS Replication service or the
    migration from NTFRS to DFS Replication is not finished (Get-MtAnssiAdSysvolMigrationFinding).
    Otherwise skips when the migration state was not read or holds a value that is no state, and
    passes when every controller has a subscription and the migration is Eliminated or was never
    recorded (the result says which).

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Missing
    The controllers without a subscription.

    .PARAMETER Unknown
    The controller accounts whose distinguished name was not returned.

    .PARAMETER Read
    The result of Read-MtAnssiAdSysvolMigration.

    .PARAMETER EntraNote
    The sentence from Format-MtAnssiAdEntraKerberosNote, when an Entra Kerberos object was left
    out or could not be told apart.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    Write-MtAnssiAdSysvolVerdict -Controller $c -Missing $m -Unknown @() -Read $read -State $s

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object[]] $Controller,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Missing,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Unknown,
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $State,
        [AllowEmptyString()] [string] $EntraNote = ''
    )

    $judged = Get-MtAnssiAdSysvolMigrationFinding -GlobalFlag $Read.GlobalFlag `
        -Local $Read.Local -FrsMemberCount $Read.FrsMemberCount
    $migration = Format-MtAnssiAdSysvolMigrationText -Finding $judged -Note $Read.Note

    if ($Missing.Count -gt 0 -or $migration.Failure) {
        $text = Format-MtAnssiAdSysvolFailure -Controller $Controller `
            -Missing $Missing -Unknown $Unknown -Migration $migration -ReadReason $Read.Reason
        Add-MtTestResultDetail -Result ((@($text, $EntraNote,
                    (Get-MtAnssiAdListObjectNote -State $State)) -ne '') -join "`n`n")
        return $false
    }
    if ($Unknown.Count -gt 0) {
        $msg = "$($Unknown.Count) of $($Controller.Count) domain controllers could not be " +
        'assessed: their distinguished name was not returned.'
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason ((@($msg, $EntraNote) -ne '') -join ' ')
        return $null
    }
    if ($Read.Reason) {
        $msg = "$($Read.Reason) The SYSVOL subscriptions exist, but without the migration state " +
        'the test cannot tell whether NTFRS still replicates SYSVOL.'
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason ((@($msg, $EntraNote) -ne '') -join ' ')
        return $null
    }
    if ($migration.Unassessed) {
        Add-MtTestResultDetail -SkippedBecause Custom `
            -SkippedCustomReason ((@($migration.Unassessed, $EntraNote) -ne '') -join ' ')
        return $null
    }
    $pass = "All $($Controller.Count) domain controllers have a SYSVOL DFS Replication " +
    "subscription. $($migration.Pass)"
    return Write-MtAnssiAdListPass -State $State `
        -Result ((@($pass, $EntraNote) -ne '') -join ' ')
}
