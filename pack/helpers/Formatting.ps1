function Format-MtAnssiAdAccountList {
    <#
    .SYNOPSIS
    Writes the names of accounts as one line of text, at most ten of them.

    .DESCRIPTION
    Returns the sAMAccountName of the accounts (the name, or the distinguished name, of one that
    was read without it), sorted and escaped for markdown, joined with
    commas. Beyond ten it ends with the number of the others.

    .PARAMETER Account
    The privileged accounts.

    .EXAMPLE
    Format-MtAnssiAdAccountList -Account $accounts

    Returns 'alice, bob'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account
    )

    $names = @($Account | ForEach-Object {
            $item = $_.Item
            @($item.SamAccountName, $item.Name, $item.DistinguishedName).Where({ $_ }, 'First')
        } | Sort-Object)
    $shown = @($names | Select-Object -First 10 | ForEach-Object { Get-MtSafeMarkdown $_ })
    $text = $shown -join ', '
    if ($names.Count -gt 10) { $text += " and $($names.Count - 10) more" }
    return $text
}

function Format-MtAnssiAdAceControlTable {
    <#
    .SYNOPSIS
    Renders the dangerous rights found by Get-MtAnssiAdAceControl as a markdown table.

    .DESCRIPTION
    One line per right, the most severe first, then by object and trustee name. The object is
    shown by its distinguished name without the domain, since objects can share a name, followed
    by the DisplayName of the row in parentheses when a caller gave one. The trustee is
    shown by its name (Get-MtAnssiAdTrusteeName), or by its SID when it is not known (for example
    a deleted account or a principal of another domain). The table is capped
    by ConvertTo-MtAnssiAdMarkdownTable. When a trustee is an Exchange group, the note of
    Get-MtAnssiAdExchangeNote follows the table after a blank line.

    .PARAMETER Row
    The rows of Get-MtAnssiAdAceControl.

    .PARAMETER Principal
    The collected users, computers and groups, used to name the trustees.

    .EXAMPLE
    Format-MtAnssiAdAceControlTable -Row $rows -Principal @($adState.Users + $adState.Groups)

    Returns a table with the Domain, Object, Trustee, Right, Severity and Inherited columns,
    plus Published by or Linked at when a row carries them (certificate templates and GPOs).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = Get-MtAnssiAdTrusteeName -Principal $Principal

    $view = foreach ($entry in $Row) {
        $sid = [string]$entry.Sid
        $trustee = @($name[$sid], $sid).Where({ $_ }, 'First')[0]
        $object = Get-MtAnssiAdDnRelative -DistinguishedName $entry.DistinguishedName
        if ($entry.DisplayName) { $object += " ($($entry.DisplayName))" }
        [PSCustomObject]@{ Entry = $entry; Object = $object; Trustee = $trustee }
    }
    $sorted = @($view | Sort-Object -Property { $_.Entry.Level }, Object, Trustee)
    $columns = [ordered]@{
        'Object'    = { $_.Object }
        'Trustee'   = { $_.Trustee }
        'Right'     = { $_.Entry.Control }
        'Severity'  = { Get-MtAnssiAdSeverity -Grade $_.Entry.Level }
        'Inherited' = { if ($_.Entry.IsInherited) { 'Yes' } else { 'No' } }
    }
    if (@($sorted.Entry.PublishedBy | Where-Object { $_ }).Count -gt 0) {
        $columns['Published by'] = { $_.Entry.PublishedBy }
    }
    if (@($sorted.Entry.LinkedAt | Where-Object { $_ }).Count -gt 0) {
        $columns['Linked at'] = {
            @($_.Entry.LinkedAt | ForEach-Object {
                    Get-MtAnssiAdDnRelative -DistinguishedName ([string]$_) }) -join ', '
        }
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $sorted `
        -DomainSource { $_.Entry.DistinguishedName } -Column $columns
    $note = Get-MtAnssiAdExchangeNote -Trustee @($view.Trustee)
    if (-not $note) { return $table }
    return "$table`n$note"
}

function Format-MtAnssiAdAdminCountCause {
    <#
    .SYNOPSIS
    Writes the possible causes of the adminCount findings of ANSSI-AD-051.

    .DESCRIPTION
    A value other than 1 was written by someone. An unset value may have been cleared, but can
    also mean that SDProp, which sets adminCount every 60 minutes by default, has not reached the
    account yet, or that dSHeuristics excludes the group from the protection. Returns a sentence
    for each kind present among the findings, each with a space before it.

    .PARAMETER Split
    The result of Select-MtAnssiAdAdminCountGap (Finding, Inferred).

    .EXAMPLE
    Format-MtAnssiAdAdminCountCause -Split $split

    Returns the sentences, or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Split
    )

    $cause = ''
    if (@($Split.Finding).Count -gt $Split.Inferred) {
        $cause = ' Someone may have changed it, possibly to hide the account from tools that ' +
        'look for adminCount.'
    }
    if ($Split.Inferred -gt 0) {
        $cause += " $($Split.Inferred) of them were returned without adminCount, taken as " +
        'unset because the same read returned it for other accounts. Someone may have cleared ' +
        'it, or the SDProp process, which runs every 60 minutes by default, has not reached ' +
        'the account yet, or dSHeuristics excludes the group from the protection.'
    }
    return $cause
}

function Format-MtAnssiAdBroadNote {
    <#
    .SYNOPSIS
    Writes the sentence that says which groups of ordinary accounts a privileged group holds.

    .DESCRIPTION
    Such a nesting makes ordinary accounts, computers or guests privileged. The checks of
    permissions still treat them as ordinary, and the reader needs to know why. Returns an empty
    string when there is none; otherwise one sentence per pair of groups, escaped, and the rule.

    .PARAMETER Broad
    The Broad list of Get-MtAnssiAdTrustedReach.

    .PARAMETER Principal
    The collected users, computers and groups, which give the names.

    .EXAMPLE
    Format-MtAnssiAdBroadNote -Broad $reach.Broad -Principal $principal

    Returns 'Domain Users is nested in the privileged group Print Operators. ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Broad,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Principal
    )

    if ($Broad.Count -eq 0) { return '' }
    $name = Get-MtAnssiAdTrusteeName -Principal $Principal
    $pair = foreach ($item in $Broad) {
        $label = @($name[$item.Sid], $item.Sid).Where({ $_ }, 'First')[0]
        "$(Get-MtSafeMarkdown $label) is nested in the privileged group " +
        "$(Get-MtSafeMarkdown $item.Group)."
    }
    return "$(@($pair | Sort-Object -Unique) -join ' ') This makes whoever is in it, or uses it, " +
    'privileged, and must be repaired first. Their rights are still judged here as those of ' +
    'ordinary accounts.'
}

function Format-MtAnssiAdCaHostGap {
    <#
    .SYNOPSIS
    Writes the sentences that say which servers could not be recognised as those of a CA.

    .DESCRIPTION
    One sentence for each CA whose host was not accepted on the objects of its CA, with the
    reason, and one when the certificates of the CAs could not be read at all. Names are escaped
    for markdown. Returns nothing when every host was accepted.

    .PARAMETER Read
    The result of Get-MtAnssiAdPkiContainerAssessment.

    .PARAMETER SafeIdentity
    The identity that read, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Format-MtAnssiAdCaHostGap -Read $read -SafeIdentity $reader.SafeIdentity

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Read,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    foreach ($item in $Read.UnverifiedHost) {
        "The host $(Get-MtSafeMarkdown $item.HostName) of the CA " +
        "$(Get-MtSafeMarkdown $item.CaName) was not accepted on the objects of its CA. " +
        $item.Reason
    }
    if ($Read.CertificateFailure) {
        $failure = Format-MtAnssiAdReadFailure -Subject 'The certificates of the CAs' `
            -ErrorRecord $Read.CertificateFailure -SafeIdentity $SafeIdentity
        "$failure No server could be recognised as that of a CA."
    }
}

function Format-MtAnssiAdCertificateGap {
    <#
    .SYNOPSIS
    Says how many objects that hold CA certificates were returned without their cACertificate
    value.

    .DESCRIPTION
    Returns a text for the result, empty when no object is given. Enrollment services
    (pKIEnrollmentService) are counted apart: one can also be left over from a certification
    authority that no longer exists, and is then removed. An object whose class was not returned
    is counted with the others.

    .PARAMETER Object
    The objects returned without cACertificate, as Search-MtAnssiAdLdap returns them, with
    objectClass.

    .EXAMPLE
    Format-MtAnssiAdCertificateGap -Object @()

    Returns ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object
    )

    $service = @($Object | Where-Object {
            $_.Attribute['objectClass'] -contains 'pKIEnrollmentService'
        }).Count
    $other = $Object.Count - $service
    $gap = ''
    if ($other -gt 0) {
        $gap += 'Objects that hold CA certificates returned without their cACertificate value ' +
        "were not assessed: $other (the identity may lack read access to it). "
    }
    if ($service -gt 0) {
        $gap += 'Enrollment services returned without their cACertificate value were not ' +
        "assessed: $service (the identity may lack read access to it, or the object may be left " +
        'over from a certification authority that no longer exists). '
    }
    return $gap
}

function Format-MtAnssiAdControllerGap {
    <#
    .SYNOPSIS
    Writes the sentence that names the domain controller entries nothing can be looked up from.

    .DESCRIPTION
    The entry of a domain controller in the sites names its computer account (serverReference),
    and its own name gives the site. When the account is missing, not even the domain of the
    controller is known, so it is not judged. A check that judges the sites needs the site too.
    Returns an empty string when every entry has what the check needs; otherwise the number of
    entries and up to three names, escaped.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .PARAMETER NeedSite
    The check needs the site of each domain controller.

    .EXAMPLE
    Format-MtAnssiAdControllerGap -DomainController $adState.DomainControllers

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController,

        [switch] $NeedSite
    )

    $lost = @($DomainController | Where-Object {
            -not $_.ServerReference -or ($NeedSite -and
                $_.DistinguishedName -notmatch ',CN=Servers,CN=.+,CN=Sites,')
        })
    if ($lost.Count -eq 0) { return '' }
    $shown = foreach ($item in ($lost | Select-Object -First 3)) {
        Get-MtSafeMarkdown ([string]$item.DistinguishedName)
    }
    $missing = if ($NeedSite) { 'no computer account or no site' } else { 'no computer account' }
    $more = if ($lost.Count -gt 3) { ', and others' } else { '' }
    return "$($lost.Count) domain controller entries name $missing, so these controllers were " +
    "not assessed: $($shown -join '; ')$more."
}

function Format-MtAnssiAdDate {
    <#
    .SYNOPSIS
    Formats a directory timestamp for an ANSSI Active Directory test result.

    .DESCRIPTION
    Returns the date as yyyy-MM-dd, or the text given in NullText when the directory holds no
    value, for example an account that never logged on.

    .PARAMETER Date
    The timestamp to format.

    .PARAMETER NullText
    The text returned when Date is null.

    .EXAMPLE
    Format-MtAnssiAdDate -Date $user.LastLogonDate

    Returns 2026-10-02 for a logon on that day, or Never when the account never logged on.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [Nullable[datetime]] $Date,

        [string] $NullText = 'Never'
    )

    if ($null -eq $Date) {
        return $NullText
    }

    return $Date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
}

function Format-MtAnssiAdDelegationTable {
    <#
    .SYNOPSIS
    Writes the result table of ANSSI-AD-008 and ANSSI-AD-010.

    .DESCRIPTION
    One row per account of Get-MtAnssiAdPrivilegedDelegation, sorted by name, with its type,
    enabled state, protocol transition and privileged targets. A target on a domain controller
    that has no computer account in this domain is followed by what it is, in parentheses. Every
    cell is escaped by ConvertTo-MtAnssiAdMarkdownTable; a value that was not read shows empty.

    .PARAMETER Account
    The accounts returned by Get-MtAnssiAdPrivilegedDelegation.

    .EXAMPLE
    Format-MtAnssiAdDelegationTable -Account $findings

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Account
    )

    return ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($Account | Sort-Object -Property Name) `
        -Column ([ordered]@{
            'Account'             = { $_.Name }
            'Type'                = { $_.Type }
            'Enabled'             = { $_.Enabled }
            'Protocol transition' = { $_.ProtocolTransition }
            'Privileged targets'  = { Format-MtAnssiAdDelegationTarget -Account $_ }
        })
}

function Format-MtAnssiAdDnsAdminsGap {
    <#
    .SYNOPSIS
    Writes the sentence that says why members of DnsAdmins may be missing.

    .DESCRIPTION
    Members can be missing when a group walked hides some, when the primary group of an account
    was not read (it may be one of these groups), or when the SID of DnsAdmins or of a group
    nested in it was not read, since the accounts that have a group as primary group are found by
    its SID. Returns an empty string otherwise.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Group
    The distinguished names of DnsAdmins and the groups nested in it.

    .EXAMPLE
    Format-MtAnssiAdDnsAdminsGap -Privileged $privileged -Group $reach.Group

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [string[]] $Group
    )

    $bare = @($Group | ForEach-Object { $Privileged.Index.ByDn[$_] } |
            Where-Object { $_ -and -not $_.Sid })
    $parts = @(
        Format-MtAnssiAdHiddenMemberGap -Privileged $Privileged -Group $Group
        if ($Privileged.UnknownPrimaryGroup -gt 0) {
            "$($Privileged.UnknownPrimaryGroup) users or computers have a primary group that " +
            'was not read'
        }
        if ($bare.Count -gt 0) {
            "the SID of $($bare.Count) groups was not read " +
            "($(Format-MtAnssiAdAccountList -Account $bare))"
        }
    ).Where({ $_ })
    if ($parts.Count -eq 0) { return '' }
    return "The members of DnsAdmins may be incomplete: $($parts -join ', and ')."
}

function Format-MtAnssiAdEmptyNestedNote {
    <#
    .SYNOPSIS
    Names the nested groups that show no member.

    .DESCRIPTION
    Neither the member attribute of these groups nor a search for memberOf returned a member. They
    are most likely empty, but a restriction that hides both cannot be told from that, and the
    note says so. A group that is the primary group of an account (such as Domain Users) is not
    empty, but it can hide other members in the same way: it is named apart, as a group of which
    only these accounts were found. Returns an empty string when there are no such groups;
    otherwise the note, with at most ten names of each kind (Format-MtAnssiAdAccountList).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with NoMember and Index.

    .PARAMETER Group
    The distinguished names of the groups walked.

    .PARAMETER Root
    The distinguished names of the groups the walk started from: they are not named here.

    .EXAMPLE
    Format-MtAnssiAdEmptyNestedNote -Privileged $privileged -Group $reach.Group -Root $rootDn

    Returns '' or the note.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Group,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Root
    )

    $silent = @(foreach ($dn in $Group) {
            if ($dn -notin $Root -and $Privileged.NoMember.Contains($dn)) {
                $Privileged.Index.ByDn[$dn]
            }
        })
    $byPrimary = $Privileged.Index.ByPrimaryGroup
    $empty = @($silent | Where-Object { -not $byPrimary.ContainsKey([string]$_.Sid) })
    $primary = @($silent | Where-Object { $byPrimary.ContainsKey([string]$_.Sid) })
    $note = ''
    if ($empty.Count -gt 0) {
        $note = "$($empty.Count) nested groups returned no member and were taken as empty " +
        "($(Format-MtAnssiAdAccountList -Account $empty)): a restriction on reading their " +
        'members would go unnoticed. '
    }
    if ($primary.Count -gt 0) {
        $note += "$($primary.Count) nested groups returned no member; only accounts that have " +
        "them as primary group were found ($(Format-MtAnssiAdAccountList -Account $primary)). "
    }
    return $note
}

function Format-MtAnssiAdEntraKerberosNote {
    <#
    .SYNOPSIS
    Writes the sentence that names the Microsoft Entra Kerberos object left out of a test.

    .DESCRIPTION
    A test that leaves the AzureADKerberos object out of its domain controllers says so in its
    result, whatever the verdict. When the object could not be told apart from a read-only
    controller, the sentence says that instead. Returns an empty string when there is nothing
    to say. Names go through Get-MtSafeMarkdown.

    .PARAMETER Resolution
    The object returned by Resolve-MtAnssiAdEntraKerberosController.

    .EXAMPLE
    Format-MtAnssiAdEntraKerberosNote -Resolution $resolved

    Returns the sentence, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Resolution
    )

    if ($null -ne $Resolution.Entra) {
        $name = Get-MtSafeMarkdown ([string]$Resolution.Entra.Computer.Name)
        return "The computer account $name is the Microsoft Entra Kerberos server object (found " +
            'by its SID). It stands for no server, so it is not counted as a domain controller.'
    }
    if (@($Resolution.Undetermined).Count -gt 0) {
        $names = (@($Resolution.Undetermined) | ForEach-Object { Get-MtSafeMarkdown $_ }) -join ', '
        return "It could not be told whether $names (read-only, without an entry in the sites) " +
            "is the Microsoft Entra Kerberos server object, which stands for no server: " +
            "$(Get-MtSafeMarkdown $Resolution.Reason). It is judged as a domain controller."
    }
    return ''
}

function Format-MtAnssiAdForestRootNote {
    <#
    .SYNOPSIS
    Writes the sentences that say who was not checked because the domain is not the forest root.

    .DESCRIPTION
    The Enterprise Admins group of the forest root domain is a member of Administrators in every
    domain of the forest. A domain controller of another domain does not hold its members, so a
    check of the privileged accounts leaves them out, whatever its verdict. A run against the root
    cannot follow the members that belong to other domains, so an account of this domain that is
    only in that group is not judged there either. Returns the sentences,
    escaped and followed by a space, or an empty string for any domain that is not known to be a
    child domain.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Format-MtAnssiAdForestRootNote -Domain $adState.Domain

    Returns '' in the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Domain
    )

    if (-not (Test-MtAnssiAdChildDomain -Domain $Domain)) { return '' }
    return 'The members of Enterprise Admins of the forest root domain ' +
    "$(Get-MtSafeMarkdown ([string]$Domain.Forest)), who administer this domain too, were not " +
    'checked here: run the pack against the root domain too. Neither run judges an account of ' +
    'this domain that is an administrator only through that group. '
}

function Format-MtAnssiAdGpoLinkGap {
    <#
    .SYNOPSIS
    Writes the sentences that say which links of GPOs were not read.

    .DESCRIPTION
    One sentence each for a container that links a GPO by default but showed no link, for the
    containers that were not read, and for the links that were not read to their end. Names are
    escaped, at most three per sentence. Returns nothing when every link was read.

    .PARAMETER Read
    The result of Get-MtAnssiAdPrivilegedGpo.

    .EXAMPLE
    Format-MtAnssiAdGpoLinkGap -Read $read

    Returns the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Read
    )

    $sentence = [ordered]@{
        NoLink           = 'The directory returned no gPLink for {1}, which links a GPO by ' +
        'default: the attribute is probably not readable, so links of other containers may be ' +
        'missing too.'
        MissingContainer = '{0} containers of privileged accounts were not read, so the GPOs ' +
        'that apply to these accounts were not assessed: {1}.'
        UnreadLink       = 'The gPLink of {0} containers or sites was not read to its end, so ' +
        'more GPOs may apply: {1}.'
    }
    foreach ($name in $sentence.Keys) {
        $dn = @($Read.$name)
        if ($dn.Count -eq 0) { continue }
        $shown = @($dn | Select-Object -First 3 | ForEach-Object { Get-MtSafeMarkdown $_ })
        $sentence[$name] -f $dn.Count, ($shown -join '; ')
    }
}

function Format-MtAnssiAdHiddenClassGap {
    <#
    .SYNOPSIS
    Says how many objects were not assessed because they hide their class.

    .DESCRIPTION
    Returns an empty string for 0; otherwise a sentence with the number, followed by a space.
    The check must not pass then: one of these objects may be one that it judges.

    .PARAMETER Count
    The number of objects returned without objectClass.

    .PARAMETER Kind
    What they may be, in the plural and without article, for example 'display specifiers'.

    .EXAMPLE
    Format-MtAnssiAdHiddenClassGap -Count 2 -Kind 'display specifiers'

    Returns 'Not assessed: 2 objects that hide their class ... may be display specifiers. '.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count,

        [Parameter(Mandatory)]
        [string] $Kind
    )

    if ($Count -eq 0) { return '' }
    return "Not assessed: $Count objects that hide their class from the identity and may be " +
    "$Kind. "
}

function Format-MtAnssiAdHiddenGroupGap {
    <#
    .SYNOPSIS
    Says how many objects may be groups of the domain whose nesting was not judged.

    .DESCRIPTION
    Counts the objects of Get-MtAnssiAdHiddenGroupDn. Returns an empty string for none; otherwise a
    sentence with the number, followed by a space. The check must not pass then.

    .PARAMETER Row
    Every row of the search, as Search-MtAnssiAdLdap returns them with memberOf.

    .PARAMETER Picked
    The result of Split-MtAnssiAdClassRow for the class group.

    .PARAMETER State
    The state returned by Get-MtADDomainState, whose ProtocolEvidence names the domain partition
    and whose RootDSE names the configuration partition.

    .EXAMPLE
    Format-MtAnssiAdHiddenGroupGap -Row $rows -Picked $picked -State $adState

    Returns '' when every group of the domain was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Picked,

        [Parameter(Mandatory)]
        [object] $State
    )

    $count = @(Get-MtAnssiAdHiddenGroupDn -Row $Row -Group $Picked.Row -Hidden $Picked.Hidden `
            -DomainDn $State.ProtocolEvidence.DefaultNamingContext `
            -ConfigurationDn ([string]$State.RootDSE.ConfigurationNamingContext)).Count
    if ($count -eq 0) { return '' }
    return "Not assessed: $count objects that may be groups: they hide their class, or a group " +
    'is a member of them but they were not returned. '
}

function Format-MtAnssiAdHiddenMemberGap {
    <#
    .SYNOPSIS
    Writes the clause that names the groups with members found only by memberOf.

    .DESCRIPTION
    Such a group does not list every member to the identity, so others may be missing. Returns an
    empty string when none of the groups has any; otherwise the number of these members and the
    names of the groups, at most ten (Format-MtAnssiAdAccountList).

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with HiddenCount and Index.

    .PARAMETER Group
    The distinguished names of the groups walked.

    .EXAMPLE
    Format-MtAnssiAdHiddenMemberGap -Privileged $privileged -Group $reach.Group

    Returns '' or the clause.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Group
    )

    $count = 0
    $entries = foreach ($dn in $Group) {
        if ($Privileged.HiddenCount[$dn] -gt 0) {
            $count += $Privileged.HiddenCount[$dn]
            $Privileged.Index.ByDn[$dn]
        }
    }
    if ($count -eq 0) { return '' }
    return "$count members of the privileged groups were found only by their memberOf attribute " +
    "($(Format-MtAnssiAdAccountList -Account $entries)), so the groups may hide others"
}

function Format-MtAnssiAdKrbtgtGap {
    <#
    .SYNOPSIS
    Writes the sentences of ANSSI-AD-069 about what it could not judge.

    .DESCRIPTION
    Names the number of accounts whose link comes from an account with unread flags, and the
    number of users whose account name was not read. Each sentence appears only when its number
    is above 0; the result is empty when both are 0.

    .PARAMETER Account
    The krbtgt_ accounts of Read-MtAnssiAdRodcKrbtgt.

    .PARAMETER UnreadUser
    The number of users whose account name was not read.

    .PARAMETER UserCount
    The number of users.

    .EXAMPLE
    Format-MtAnssiAdKrbtgtGap -Account $accounts -UnreadUser 1 -UserCount 20

    Returns '1 of 20 user accounts could not be assessed: their account name was not read.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [int] $UnreadUser,

        [Parameter(Mandatory)]
        [int] $UserCount
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    $doubtful = @($Account | Where-Object { $_.IsLinkUnread })
    if ($doubtful.Count -gt 0) {
        $parts.Add("$($doubtful.Count) of $($Account.Count) krbtgt_ accounts could not be " +
            'assessed: the userAccountControl of the account that links to them was not read, ' +
            'so it may not be a read-only domain controller.')
    }
    if ($UnreadUser -gt 0) {
        $parts.Add("$UnreadUser of $UserCount user accounts could not be assessed: their " +
            'account name was not read.')
    }
    return $parts -join ' '
}

function Format-MtAnssiAdLeftOutNote {
    <#
    .SYNOPSIS
    Says which objects the check of object owners left out, and why.

    .DESCRIPTION
    Returns an empty string when both counts are 0. Otherwise, for each count above 0: the number
    of objects that hide their class, what these objects are (Test-MtAnssiAdHiddenClassRelevant)
    and what that does not prove; the number of Exchange health mailboxes, which ANSSI leaves out,
    and where they are. Each sentence ends with a space.

    .PARAMETER Count
    The LeftOutCount of Search-MtAnssiAdObjectOwner.

    .PARAMETER HealthMailboxCount
    The HealthMailboxCount of Search-MtAnssiAdObjectOwner.

    .EXAMPLE
    Format-MtAnssiAdLeftOutNote -Count 2

    Returns 'Left out: 2 objects that hide their class ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count,

        [int] $HealthMailboxCount
    )

    $note = ''
    if ($Count -gt 0) {
        $note = "Left out: $Count objects that hide their class and SID where Windows hides it " +
        'by default: below CN=System, in the quota, TPM and infrastructure containers, the ' +
        'container CN=Keys, or named like the BitLocker data of a computer. The place or name is ' +
        'no proof that none is a user, group, computer, organizational unit or GPO. '
    }
    if ($HealthMailboxCount -gt 0) {
        $note += "Left out, as ANSSI does: $HealthMailboxCount Exchange health mailbox " +
        'account(s), named HealthMailbox and 32 hexadecimal digits, directly in ' +
        'CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects, where Exchange creates ' +
        'them. '
    }
    return $note
}

function Format-MtAnssiAdMemberGap {
    <#
    .SYNOPSIS
    Says what is missing from the members read of a group, or nothing.

    .DESCRIPTION
    Returns a text for the result, empty when nothing is known to be missing, that gives:

    - the number of members that only the memberOf search found: the member attribute of the group
      is then hidden from the identity, at least in part, so members that this search cannot find
      may be missing;
    - the number of members held in the domain whose SID was not read.

    .PARAMETER HiddenCount
    The HiddenCount of the group returned by Get-MtAnssiAdGroupMember.

    .PARAMETER UnreadCount
    The number of members held in the domain whose SID was not read.

    .EXAMPLE
    Format-MtAnssiAdMemberGap -HiddenCount 0 -UnreadCount 0

    Returns ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $HiddenCount,

        [Parameter(Mandatory)]
        [int] $UnreadCount
    )

    $gap = ''
    if ($HiddenCount -gt 0) {
        $gap += 'The group does not list every member to the identity, so others may be missing. ' +
        "Members found only by their memberOf attribute: $HiddenCount. "
    }
    if ($UnreadCount -gt 0) {
        $gap += 'Members held in the domain whose SID could not be read were not assessed: ' +
        "$UnreadCount (the identity may lack read access to them). "
    }
    return $gap
}

function Format-MtAnssiAdNeverRevealUnassessed {
    <#
    .SYNOPSIS
    Writes the sentence of ANSSI-AD-065 about the read-only domain controllers not assessed.

    .DESCRIPTION
    An RODC cannot be assessed when the pack's read did not return it, or when a required group
    was not found among the collected groups. The sentence gives their number, says that the
    read did not return some of them only when it did not, and names the required groups that
    were not found, once each.

    .PARAMETER Unassessed
    The number of RODCs not assessed.

    .PARAMETER Total
    The number of RODCs.

    .PARAMETER Unread
    The number of RODCs the read did not return.

    .PARAMETER Unknown
    The names of the required groups that were not found, with repeats.

    .EXAMPLE
    Format-MtAnssiAdNeverRevealUnassessed -Unassessed 1 -Total 2 -Unread 0 `
        -Unknown 'Backup Operators'

    Returns '1 of 2 read-only domain controllers could not be fully assessed: the collected
    groups do not hold Backup Operators.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Unassessed,

        [Parameter(Mandatory)]
        [int] $Total,

        [Parameter(Mandatory)]
        [int] $Unread,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Unknown
    )

    $names = @($Unknown | Where-Object { $_ } | Select-Object -Unique)
    $causes = [System.Collections.Generic.List[string]]::new()
    if ($Unread -gt 0) { $causes.Add('the read did not return them') }
    if ($names.Count -gt 0) {
        $causes.Add('the collected groups do not hold ' + ($names -join ', '))
    }
    return "$Unassessed of $Total read-only domain controllers could not be fully assessed: " +
    ($causes -join ', or ') + '.'
}

function Format-MtAnssiAdObjectName {
    <#
    .SYNOPSIS
    Writes the names of accounts that a check could not judge, at most ten of them.

    .DESCRIPTION
    Whoever owns an account can hide a value of it and so keep a check from passing: the result
    must name it. Takes the accounts as Maester or the pack read them and returns their names in
    the form of Format-MtAnssiAdAccountList, sorted, escaped for markdown, and 'and N more'
    beyond ten. An account without a name is given by its distinguished name.

    .PARAMETER InputObject
    The accounts, with SamAccountName, Name or DistinguishedName.

    .EXAMPLE
    Format-MtAnssiAdObjectName -InputObject $unread

    Returns 'SRV1$, SRV2$'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]] $InputObject
    )

    $wrapped = foreach ($item in $InputObject) { [pscustomobject]@{ Item = $item } }
    return Format-MtAnssiAdAccountList -Account @($wrapped)
}

function Format-MtAnssiAdPossibleRight {
    <#
    .SYNOPSIS
    Builds the table of the rights that may be legitimate, each with the reason of the doubt.

    .DESCRIPTION
    Shows up to 20 rights and then their number. The first right of every trustee comes before
    the second of any, the most severe first, so that one trustee with many rights cannot push
    another off the table.

    .PARAMETER Row
    The rights, each with Entry (the row of Get-MtAnssiAdAceControl) and Why.

    .PARAMETER Principal
    The collected users, computers and groups, which name the trustees.

    .EXAMPLE
    Format-MtAnssiAdPossibleRight -Row $possible -Principal $context.Principal

    Returns the markdown table.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Principal
    )

    $name = Get-MtAnssiAdTrusteeName -Principal $Principal
    $seen = @{}
    $view = foreach ($item in ($Row | Sort-Object -Property { $_.Entry.Level } -Stable)) {
        $sid = [string]$item.Entry.Sid
        $seen[$sid]++
        [PSCustomObject]@{
            Entry = $item.Entry; Why = $item.Why; Turn = $seen[$sid]
            Trustee = @($name[$sid], $sid).Where({ $_ }, 'First')[0]
        }
    }
    $sorted = @($view | Sort-Object -Property Turn, { $_.Entry.Level }, Trustee -Stable)
    return ConvertTo-MtAnssiAdMarkdownTable -InputObject $sorted -MaxRow 20 `
        -DomainSource { $_.Entry.DistinguishedName } -Column ([ordered]@{
            'Object'   = { Get-MtAnssiAdDnRelative -DistinguishedName $_.Entry.DistinguishedName }
            'Trustee'  = { $_.Trustee }
            'Right'    = { $_.Entry.Control }
            'Severity' = { Get-MtAnssiAdSeverity -Grade $_.Entry.Level }
            'Doubt'    = { $_.Why }
        })
}

function Format-MtAnssiAdPossibleServer {
    <#
    .SYNOPSIS
    Writes the table of all the computers that may be stale servers.

    .DESCRIPTION
    These computers do not prevent a pass, so the result must show every one: whoever may create
    computer accounts could otherwise push a real server out of a short list. Returns a heading
    line and the table, to put after the text and the findings, or an empty text when there are
    none. The computers without a date come first, then the oldest.

    .PARAMETER Stale
    The computers, as in Stale of Get-MtAnssiAdStaleComputer, with Computer and Date.

    .PARAMETER DateHeader
    The header of the date column.

    .EXAMPLE
    Format-MtAnssiAdPossibleServer -Stale $possible -DateHeader 'Last logon'

    Returns the heading and one row for each computer, with its date and its enabled state.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Stale,

        [Parameter(Mandatory)]
        [string] $DateHeader
    )

    if ($Stale.Count -eq 0) { return '' }
    # 10000 is the most the table can show; it says so when there are more.
    $table = ConvertTo-MtAnssiAdMarkdownTable -MaxRow 10000 `
        -InputObject @($Stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Computer'  = {
                $_.Computer | ForEach-Object {
                    @($_.SamAccountName, $_.Name, $_.DistinguishedName).Where({ $_ }, 'First')
                }
            }
            $DateHeader = { Format-MtAnssiAdDate $_.Date -NullText 'Never or not read' }
            'Enabled'   = { if ($null -eq $_.Computer.Enabled) { 'Not read' } else { 'Yes' } }
        })
    return "`n`nComputers that may be servers:`n`n$table"
}

function Format-MtAnssiAdPrivilegedTargetGap {
    <#
    .SYNOPSIS
    Says why a delegation target could belong to a privileged account the pack does not know.

    .DESCRIPTION
    Returns an empty string when the list of privileged accounts is complete, or when the domain
    has no delegation: no target is then left to judge. In List Object mode, an account with a
    delegation can be hidden as well, so the sentence about the mode is returned even then.
    Otherwise returns why the privileged accounts could not be listed, or the note of
    Format-MtAnssiAdUnresolvedNote.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER DelegationCount
    The number of accounts with a delegation that the pack read.

    .EXAMPLE
    Format-MtAnssiAdPrivilegedTargetGap -Privileged $privileged -DelegationCount $rows.Count

    Returns '' or the sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [int] $DelegationCount
    )

    if ($DelegationCount -eq 0) { return [string]$Privileged.ListObjectGap }
    if ($Privileged.Reason) {
        return 'Privileged accounts other than domain controllers and krbtgt were not assessed. ' +
        $Privileged.Reason
    }
    return Format-MtAnssiAdUnresolvedNote -Privileged $Privileged
}

function Format-MtAnssiAdReadFailure {
    <#
    .SYNOPSIS
    Writes the sentence for a test result when the pack's own read of the directory failed.

    .DESCRIPTION
    A test that catches the error of a read (Search-MtAnssiAdLdap or a search built on it) reports
    the data as not assessed, never as a pass. This gives that sentence: what was not assessed,
    as which identity, and the error on one line, at most 300 characters, escaped for markdown.

    .PARAMETER Subject
    What was read, as the start of the sentence, for example 'User accounts'.

    .PARAMETER ErrorRecord
    The error the read threw ($_ in a catch block).

    .PARAMETER SafeIdentity
    The identity that read, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Format-MtAnssiAdReadFailure -Subject 'User accounts' -ErrorRecord $_ -SafeIdentity $safe

    Returns 'User accounts were not assessed: the pack could not read them as ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $message = ($ErrorRecord.Exception.Message -replace '\s+', ' ').Trim()
    if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
    if ($message.Length -eq 0) { $message = 'The error gave no message.' }
    Write-Verbose "Reading $Subject failed: $message"
    return "$Subject were not assessed: the pack could not read them as $SafeIdentity. " +
        (Get-MtSafeMarkdown $message)
}

function Format-MtAnssiAdReadNote {
    <#
    .SYNOPSIS
    Writes the sentence for a test result that says how the pack read the directory itself.

    .DESCRIPTION
    A test that reads data Maester does not collect (Search-MtAnssiAdLdap) names in its result
    what it read, as which identity, from which domain controller and over which TLS mode, and
    ends with the credential note of Get-MtAnssiAdReadContext. Every part of the context is
    already escaped for markdown; Subject is text of the test, not of the directory.

    .PARAMETER Subject
    What was read, as the start of the sentence, for example 'The groups'.

    .PARAMETER Context
    The context returned by Get-MtAnssiAdReadContext.

    .EXAMPLE
    Format-MtAnssiAdReadNote -Subject 'The groups' -Context $context

    Returns 'The groups were read by the pack as ... from ... over ..., the domain controller and
    TLS mode of Maester's connection.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)]
        [object] $Context
    )

    return "$Subject were read by the pack as $($Context.SafeIdentity) from $($Context.Server) " +
    "over $($Context.TlsMode), the domain controller and TLS mode of Maester's connection." +
    $Context.CredentialNote
}

function Format-MtAnssiAdRevealGap {
    <#
    .SYNOPSIS
    Writes the sentences of ANSSI-AD-066 about what it could not judge.

    .DESCRIPTION
    Names the number of read-only domain controllers that the pack's read did not return, the
    number returned with an empty reveal list, and the number of reveal-list entries that could
    not be resolved to a SID. Each sentence appears only when its number is above 0; the result
    is empty when all are 0.

    .PARAMETER Unread
    The number of RODCs the read did not return.

    .PARAMETER Empty
    The number of RODCs returned with an empty list.

    .PARAMETER Unresolved
    The number of entries without a SID.

    .EXAMPLE
    Format-MtAnssiAdRevealGap -Unread 0 -Empty 0 -Unresolved 2

    Returns '2 entries could not be resolved to a SID ... and were not judged.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Unread,

        [Parameter(Mandatory)]
        [int] $Empty,

        [Parameter(Mandatory)]
        [int] $Unresolved
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Unread -gt 0) {
        $parts.Add("$Unread read-only domain controllers were not returned by the read.")
    }
    if ($Empty -gt 0) {
        $parts.Add("$Empty read-only domain controllers returned an empty list. Windows puts the " +
            'Allowed RODC Password Replication Group in it when it installs an RODC, so the ' +
            'identity may lack read access to msDS-RevealOnDemandGroup.')
    }
    if ($Unresolved -gt 0) {
        $parts.Add("$Unresolved entries could not be resolved to a SID through the collected " +
            'users, computers and groups and were not judged: another domain is one possible ' +
            'cause, an object whose SID Maester did not return is another.')
    }
    return $parts -join ' '
}

function Format-MtAnssiAdSidHistoryListNote {
    <#
    .SYNOPSIS
    Says how far the privileged accounts and groups of the domain were compared with a SID history.

    .DESCRIPTION
    A complete list is stated, with the note of the pack's read. A list that may be incomplete is
    stated with the cause (Format-MtAnssiAdUnresolvedNote) and the consequence: a SID history that
    holds an account or group missing from it is not found. A list that could not be made is
    stated with its reason: only the well-known SIDs and the domain SIDs below RID 1000 were
    checked. The list never takes away a finding and never skips the test.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Format-MtAnssiAdSidHistoryListNote -Privileged $privileged

    Returns the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    if ($Privileged.Reason) {
        return 'The privileged accounts and groups of this domain could not be listed: ' +
        "$($Privileged.Reason) Only well-known SIDs and domain SIDs with a relative identifier " +
        'below 1000 were checked.'
    }
    $parts = @(
        'The SIDs of the privileged accounts and groups of this domain were compared with the ' +
        'SID histories.'
        ([string]$Privileged.ReadNote).Trim()
        ([string]$Privileged.SearchNote).Trim()
    )
    $note = ($parts | Where-Object { $_ }) -join ' '
    if ($Privileged.Complete) { return $note }

    return "$note The list may be incomplete, so a SID history that holds a privileged account " +
    'or group missing from it was not found. ' +
    (Format-MtAnssiAdUnresolvedNote -Privileged $Privileged)
}

function Format-MtAnssiAdSourceGap {
    <#
    .SYNOPSIS
    Writes the sentences that name the objects only one of the two sources found.

    .DESCRIPTION
    Maester and the pack can read as different identities, so one can find an object that the
    other misses. Says which source missed how many objects, with the names of the first ten,
    escaped for markdown. Returns an empty string when both found the same objects.

    .PARAMETER Kind
    What the objects are, in the plural, such as 'read-only domain controllers'.

    .PARAMETER OnlyPack
    The names of the objects that only the pack's own search found.

    .PARAMETER OnlyMaester
    The names of the objects that only Maester found.

    .EXAMPLE
    Format-MtAnssiAdSourceGap -Kind 'krbtgt_ accounts' -OnlyPack 'krbtgt_7' -OnlyMaester @()

    Returns a sentence that starts with Only the pack's own search, not Maester, found 1.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Kind,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $OnlyPack,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $OnlyMaester
    )

    $shown = 10
    $sentences = foreach ($side in @(
            @{ Text = "Only the pack's own search, not Maester, found"; Name = $OnlyPack }
            @{ Text = "Only Maester, not the pack's own search, found"; Name = $OnlyMaester })) {
        $names = $side.Name
        if ($null -eq $names -or $names.Count -eq 0) { continue }
        $list = @($names | Select-Object -First $shown | ForEach-Object { Get-MtSafeMarkdown $_ })
        $more = if ($names.Count -gt $shown) { " and $($names.Count - $shown) more" } else { '' }
        "$($side.Text) $($names.Count) ${Kind}: $($list -join ', ')$more."
    }
    return @($sentences) -join ' '
}

function Format-MtAnssiAdSysvolFailure {
    <#
    .SYNOPSIS
    Writes the result of the SYSVOL replication test when it fails.

    .DESCRIPTION
    Puts together what is wrong: the domain controllers without a SYSVOL subscription of the DFS
    Replication service (a table), the unfinished migration to DFS Replication, the migration
    values that could not be assessed, the reason the migration state was not read, and the
    controllers whose distinguished name was not returned.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Missing
    The controllers without a subscription (Get-MtAnssiAdControllerWithoutSysvolDfsr).

    .PARAMETER Unknown
    The controller accounts whose distinguished name was not returned.

    .PARAMETER Migration
    The result of Format-MtAnssiAdSysvolMigrationText, or $null when the state was not read.

    .PARAMETER ReadReason
    Why the migration state could not be read in full, when any part was missing or failed.

    .EXAMPLE
    Format-MtAnssiAdSysvolFailure -Controller $c -Missing $m -Unknown @() -Migration $text

    Returns the text of the failure.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Controller,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Missing,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Unknown,
        [AllowNull()] [object] $Migration,
        [string] $ReadReason
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Missing.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable `
            -InputObject @($Missing | Sort-Object -Property { $_.Computer.Name }) `
            -DomainSource { $_.Computer.DistinguishedName } `
            -Column ([ordered]@{
                'Domain controller' = { $_.Computer.Name }
                'Type'              = { $_.Type }
                'Operating system'  = { $_.Computer.OperatingSystem }
            })
        $parts.Add("$($Missing.Count) of $($Controller.Count) domain controllers have no SYSVOL " +
            'DFS Replication subscription, so they do not replicate SYSVOL with DFS Replication. ' +
            'They use the obsolete File Replication Service (NTFRS), which exposes unnecessary ' +
            'administration interfaces and is not supported by recent Windows Server versions, ' +
            "or their replication is broken.`n`n$table")
    }
    if ($Migration.Failure) { $parts.Add($Migration.Failure) }
    if ($Migration.Unassessed) { $parts.Add($Migration.Unassessed) }
    if ($ReadReason) { $parts.Add($ReadReason) }
    if ($Unknown.Count -gt 0) {
        $parts.Add("$($Unknown.Count) of $($Controller.Count) domain controllers could not be " +
            'assessed: their distinguished name was not returned.')
    }
    return $parts -join "`n`n"
}

function Format-MtAnssiAdSysvolMigrationText {
    <#
    .SYNOPSIS
    Writes the parts of the SYSVOL result that tell where the migration to DFS Replication stands.

    .DESCRIPTION
    Takes the judgement of Get-MtAnssiAdSysvolMigrationFinding and returns Failure (what is
    unfinished, with a table of the domain and the controllers), Unassessed (the values that are no
    migration state) and Pass (what the pass rests on), each empty when it does not apply. Names
    and values come from the directory and go through ConvertTo-MtAnssiAdMarkdownTable or
    Get-MtSafeMarkdown.

    .PARAMETER Finding
    The result of Get-MtAnssiAdSysvolMigrationFinding.

    .PARAMETER Note
    The sentence that says how the pack read the directory (Read-MtAnssiAdSysvolMigration).

    .EXAMPLE
    Format-MtAnssiAdSysvolMigrationText -Finding $finding -Note $read.Note

    Returns Failure, Unassessed and Pass.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Finding,

        [string] $Note
    )

    $parts = [pscustomobject]@{ Failure = ''; Unassessed = ''; Pass = '' }
    if ($Finding.Unfinished.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($Finding.Unfinished) `
            -DomainSource { $null } -Column ([ordered]@{
                'Object'       = { $_.Name }
                'State'        = { $_.State }
                'msDFSR-Flags' = { $_.Value }
            })
        $parts.Failure = 'The migration of SYSVOL replication to DFS Replication is not ' +
        'finished: the File Replication Service (NTFRS) still replicates SYSVOL until the ' +
        'state is Eliminated. Check it with dfsrmig /getmigrationstate and complete the ' +
        'migration.' +
        "`n`n$table"
    }
    if ($Finding.Unassessed.Count -gt 0) {
        $values = @($Finding.Unassessed | ForEach-Object {
                $name = Get-MtSafeMarkdown ([string]$_.Name)
                "${name}: $(Get-MtSafeMarkdown ([string]$_.Value))"
            }) -join '; '
        $parts.Unassessed = "$($Finding.Unassessed.Count) msDFSR-Flags value(s) are no state of " +
        "the SYSVOL migration, so it was not assessed: $values."
    }
    if ($Finding.NoState) {
        $parts.Pass = 'The domain records no migration state (msDFSR-Flags of ' +
        'CN=DFSR-GlobalSettings is empty or 0) and no NTFRS member object remains, so it is ' +
        'taken as created with DFS Replication. A domain whose migration state was removed ' +
        "would pass too. $Note"
    } else {
        $parts.Pass = "The SYSVOL migration is Eliminated: NTFRS no longer replicates SYSVOL. $Note"
    }
    return $parts
}

function Format-MtAnssiAdUncheckedPartition {
    <#
    .SYNOPSIS
    Names the partitions that were not searched for DNS zones because the domain controller read
    does not hold them.

    .DESCRIPTION
    Returns a markdown-safe text for the result, empty when there is no such partition. A
    partition whose type was not returned may lie outside the forest, so it is not called an
    application partition.

    .PARAMETER Custom
    The custom application partitions that the domain controller does not hold.

    .PARAMETER Untyped
    The partitions that it does not hold and whose crossRef was returned without systemFlags.

    .EXAMPLE
    Format-MtAnssiAdUncheckedPartition -Custom 'DC=CustomDns,DC=contoso,DC=com' -Untyped @()

    Returns 'These custom application partitions, ... DC=CustomDns,DC=contoso,DC=com. '.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Custom,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Untyped
    )

    $note = ''
    if ($Custom.Count -gt 0) {
        $note += 'These custom application partitions, which the domain controller read does not ' +
        "hold, were not checked for DNS zones: $(Get-MtSafeMarkdown ($Custom -join ', ')). "
    }
    if ($Untyped.Count -gt 0) {
        $note += 'These partitions, whose type was not returned (crossRef without systemFlags) ' +
        'and which the domain controller read does not hold, were not checked for DNS zones: ' +
        "$(Get-MtSafeMarkdown ($Untyped -join ', ')). "
    }
    return $note
}

function Format-MtAnssiAdUnreadDelegation {
    <#
    .SYNOPSIS
    Writes the sentence that counts the accounts returned without their delegation targets.

    .DESCRIPTION
    The search for constrained delegation matches only accounts with a msDS-AllowedToDelegateTo
    value, so a row without one is unread data, not an account without delegation. With
    ProtocolTransitionOnly, a row counts only when its userAccountControl has
    TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000) or was not read: without that flag the account
    cannot use protocol transition, whatever its targets are. Returns an empty string when no
    row counts.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-AllowedToDelegateTo and
    userAccountControl.

    .PARAMETER ProtocolTransitionOnly
    Leaves out the accounts known to have no protocol transition.

    .EXAMPLE
    Format-MtAnssiAdUnreadDelegation -Row $rows

    Returns '1 of 3 accounts returned by the search ... could not be assessed: ...'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [switch] $ProtocolTransitionOnly
    )

    $unread = 0
    foreach ($item in $Row) {
        $targets = @($item.Attribute['msDS-AllowedToDelegateTo'] | Where-Object { $_ })
        if ($targets.Count -gt 0) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $noTransition = $null -ne $flags -and ($flags -band 0x1000000) -eq 0
        if ($ProtocolTransitionOnly -and $noTransition) { continue }
        $unread++
    }
    if ($unread -eq 0) { return '' }

    return "$unread of $($Row.Count) accounts returned by the search for constrained " +
    'delegation could not be assessed: their msDS-AllowedToDelegateTo values were not returned.'
}

function Format-MtAnssiAdUnreadObjectNote {
    <#
    .SYNOPSIS
    Says how many objects could not be assessed, in whole or in part, and why.

    .DESCRIPTION
    Counts the objects with a Problem (Search-MtAnssiAdObjectSecurity) and names up to three of
    them with it, escaped for markdown. An object that has both a Problem and its entries was
    judged as far as possible and is counted too. Returns an empty string when there is none.

    .PARAMETER Object
    The objects, with DistinguishedName and Problem.

    .PARAMETER Scope
    What the objects are, in the plural, such as 'schema objects'.

    .EXAMPLE
    Format-MtAnssiAdUnreadObjectNote -Object $objects -Scope 'schema objects'

    Returns '1 of 2 schema objects could not be assessed, or only in part: ...'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $Scope
    )

    $unread = @($Object | Where-Object { $_.Problem })
    if ($unread.Count -eq 0) { return '' }
    $shown = foreach ($item in ($unread | Select-Object -First 3)) {
        $dn = Get-MtAnssiAdDnRelative -DistinguishedName $item.DistinguishedName
        $problem = ([string]$item.Problem).TrimEnd('.')
        "$(Get-MtSafeMarkdown $dn) ($(Get-MtSafeMarkdown $problem))"
    }
    $more = if ($unread.Count -gt 3) { ', and others' } else { '' }
    return "$($unread.Count) of $($Object.Count) $Scope could not be assessed, or only in part: " +
    "$($shown -join '; ')$more."
}

function Format-MtAnssiAdUnreadOwnerNote {
    <#
    .SYNOPSIS
    Writes the sentences for a result that say how many owners were not assessed, and why.

    .DESCRIPTION
    Gives the number of objects not assessed, then how many of them hide their class, then how
    many have an owner with RID 519 while the SID of the forest root domain is not known. A
    sentence is left out when its number is 0; the text is empty when every owner was assessed.
    It ends with a space, so that another sentence can follow.

    .PARAMETER Count
    The number of objects not assessed.

    .PARAMETER HiddenCount
    How many of them hide their class.

    .PARAMETER UnknownCount
    How many of them have an owner with RID 519 of an unknown domain.

    .PARAMETER RootProblem
    Why the SID of the forest root domain is not known, escaped for markdown.

    .EXAMPLE
    Format-MtAnssiAdUnreadOwnerNote -Count 2 -HiddenCount 1 -UnknownCount 0 -RootProblem ''

    Returns two sentences.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $Count,

        [Parameter(Mandatory)]
        [int] $HiddenCount,

        [Parameter(Mandatory)]
        [int] $UnknownCount,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $RootProblem
    )

    $note = ''
    if ($Count -gt 0) {
        $note = "Objects whose owner could not be read or judged were not assessed: $Count. "
    }
    if ($HiddenCount -gt 0) {
        $note += "Of these, $HiddenCount hide their class (objectClass) from the identity that " +
        'read: an owner can do that with a deny entry. '
    }
    if ($UnknownCount -gt 0) {
        $note += "Of these, $UnknownCount have an owner with RID 519, which is expected only " +
        "for the forest root domain. $RootProblem "
    }
    return $note
}

function Format-MtAnssiAdUnresolvedNote {
    <#
    .SYNOPSIS
    Writes the sentence that says why the list of privileged accounts may be incomplete.

    .DESCRIPTION
    Returns an empty string when the list is complete. Otherwise names the number of members of
    the privileged groups that could not be followed (objects of another domain or forest, foreign
    security principals, groups whose members were not read), up to three of them, escaped for
    markdown, the number of users and computers whose primary group was not read, and what the
    collected data lacks (Gap) or may hide (ListObjectGap). Members found by memberOf are in the
    list and judged; the note says that accounts missing from the list were not.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Format-MtAnssiAdUnresolvedNote -Privileged $privileged

    Returns '' or the sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    if ($Privileged.Complete) { return '' }
    $parts = [System.Collections.Generic.List[string]]::new()
    $unresolved = @($Privileged.Unresolved)
    if ($unresolved.Count -gt 0) {
        $names = @($unresolved | Select-Object -First 3 |
                ForEach-Object { Get-MtSafeMarkdown ([string]$_.DistinguishedName) }) -join '; '
        $parts.Add("$($unresolved.Count) members of the privileged groups could not be " +
            'followed (not among the objects Maester collected, such as those of another ' +
            'domain, a group whose members were not read, or an object that hides its class), ' +
            "such as $names")
    }
    if ($Privileged.UnknownPrimaryGroup -gt 0) {
        $parts.Add("$($Privileged.UnknownPrimaryGroup) users or computers have a primary group " +
            'that was not read')
    }
    foreach ($gap in $Privileged.Gap) { $parts.Add($gap) }
    $cause = if ($parts.Count -gt 0) { ": $($parts -join ', and ')" }
    $sentence = @("The list of privileged accounts may be incomplete$cause.",
        $Privileged.ListObjectGap, 'Accounts missing from the list were not assessed.')
    return @($sentence | Where-Object { $_ }) -join ' '
}

function Get-MtAnssiAdApprovalNote {
    <#
    .SYNOPSIS
    Names the reported templates that need an approval before a certificate is issued.

    .DESCRIPTION
    A template that holds all requests for a CA manager, or asks for authorized signatures, delays
    the attack until the request is approved, but ANSSI does not exclude it, so it is still
    reported. When some findings are for such templates, returns a note that starts with a blank
    line and names each of them once, in alphabetical order, escaped for markdown. Returns an
    empty string otherwise.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdEnrollmentFinding.

    .EXAMPLE
    Get-MtAnssiAdApprovalNote -Finding $findings

    Returns the note, or an empty string when no reported template needs an approval.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Finding
    )

    $held = @($Finding | Where-Object { $_.ApprovalRequired } | ForEach-Object { $_.Name } |
            Sort-Object -Unique | ForEach-Object { Get-MtSafeMarkdown $_ })
    if ($held.Count -eq 0) { return '' }

    return "`n`nRequests for these templates need manager approval or authorized signatures " +
        "before a certificate is issued: $($held -join ', '). They are still listed, because " +
        'ANSSI does not exclude them.'
}

function Get-MtAnssiAdDfl2012R2Note {
    <#
    .SYNOPSIS
    Returns a warning note when the domain functional level is below Windows Server 2012 R2.

    .DESCRIPTION
    Domain-controller-side enforcement of Protected Users and Authentication Policy Silos requires
    at least the Windows Server 2012 R2 domain functional level (level 6), while client-side
    Protected Users protections still apply on Windows 8.1 / Windows Server 2012 R2 and later
    hosts. When the collected DomainMode is recognized and below 6, this returns a warning sentence
    naming the level and feature; otherwise it returns an empty string.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Feature
    The feature name to include in the note (for example 'Protected Users').

    .EXAMPLE
    Get-MtAnssiAdDfl2012R2Note -State $adState -Feature 'Protected Users'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Feature
    )

    $mode = if ($null -ne $State -and $null -ne $State.Domain) { $State.Domain.DomainMode }
    $level = ConvertTo-MtAnssiAdFunctionalLevel -Mode $mode
    if ($null -ne $level -and $level -lt 6) {
        return "The domain functional level ($mode) is below Windows Server 2012 R2 " +
            "(level 6), which is required for domain-controller-side enforcement of $Feature."
    }
    return ''
}

function Get-MtAnssiAdEmptyForestGroupNote {
    <#
    .SYNOPSIS
    Names Schema Admins and Enterprise Admins when they were returned without members.

    .DESCRIPTION
    ANSSI asks that both groups be empty outside the operations that need them, so a missing
    member list is taken as an empty group when Administrators and Domain Admins do show members:
    the identity can then read the members of protected groups. A restriction on one of the two
    groups alone would go unnoticed, and the note says so. Returns the note, or an empty string
    when the domain does not hold the groups, they show members, or Administrators or Domain
    Admins shows none (the list is then incomplete anyway).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, NoMember and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdEmptyForestGroupNote -Result $result

    Returns '' or the note.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    if ($null -eq $Result.NoMember) { return '' }
    if (@(Get-MtAnssiAdUnreadCoreGroup -Result $Result).Count -gt 0) { return '' }
    $names = foreach ($rid in 518, 519) {
        $item = $Result.Index.BySid["$($Result.DomainSid)-$rid"].Item
        if ($null -ne $item -and $Result.NoMember.Contains([string]$item.DistinguishedName)) {
            Get-MtSafeMarkdown ([string]$item.Name)
        }
    }
    return -join @($names | ForEach-Object {
            "$_ returned no member and was taken as empty: a restriction on reading the members " +
            'of that group alone would go unnoticed. '
        })
}

function Get-MtAnssiAdExchangeNote {
    <#
    .SYNOPSIS
    Explains the rights that Exchange groups hold, when a result lists one of them.

    .DESCRIPTION
    Exchange's default (shared permissions) setup gives its security groups wide rights in the
    directory, mostly on the domain object, where they are inherited by every user and group
    that does not block inheritance. Attackers have used these rights to take over accounts and,
    in the 2019 PrivExchange attack, the domain. Microsoft's remedy is Active Directory split
    permissions. When one of the trustees in a result is Exchange Trusted Subsystem, Exchange
    Windows Permissions, Organization Management or Exchange Servers, this function returns a
    short note that names the groups found, the cause and the remedy, with a link to Microsoft
    Learn. It returns an empty string when none of them is listed. Names are matched exactly, in
    the English names that Exchange creates, without regard to case.

    .PARAMETER Trustee
    The names shown for the trustees of a result, as built by Format-MtAnssiAdAceControlTable.

    .EXAMPLE
    Get-MtAnssiAdExchangeNote -Trustee @('alice', 'Exchange Servers')

    Returns the note for the Exchange Servers group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $Trustee
    )

    $known = 'Exchange Trusted Subsystem', 'Exchange Windows Permissions',
    'Organization Management', 'Exchange Servers'
    $found = foreach ($name in $known) {
        if ($Trustee -contains $name) { $name }
    }
    if (-not $found) { return '' }

    return "Exchange groups among the trustees: $(@($found) -join ', '). Exchange's default " +
        'setup (the shared permissions model) gives these groups wide rights in the directory, ' +
        'which attackers have used to take over accounts and, in the 2019 PrivExchange attack, ' +
        'the domain. Active Directory split permissions remove the entries that Exchange adds ' +
        'for its security groups on the domain object: ' +
        'https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions'
}

function Get-MtAnssiAdPublicationNote {
    <#
    .SYNOPSIS
    Names the reported templates that a CA trusted for logon publishes.

    .DESCRIPTION
    A template that a CA trusted for logon publishes, and whose requests need no approval, can be
    used for the attack today. The others are reported too: they would be usable as soon as such a
    CA publishes them, or once the request is approved (Get-MtAnssiAdApprovalNote names these).
    When some findings are for templates of the first kind, returns a note that starts with a
    blank line and names each of them once, in alphabetical order, escaped for markdown. Returns
    an empty string otherwise.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdEnrollmentFinding.

    .EXAMPLE
    Get-MtAnssiAdPublicationNote -Finding $findings

    Returns the note, or an empty string when no reported template is published that way.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Finding
    )

    $live = @($Finding | Where-Object { $_.Trusted -and -not $_.ApprovalRequired } |
            ForEach-Object { $_.Name } | Sort-Object -Unique |
            ForEach-Object { Get-MtSafeMarkdown $_ })
    if ($live.Count -eq 0) { return '' }

    return "`n`nA CA trusted for logon publishes these templates and issues the certificates " +
        "without an approval, so the attack works today: $($live -join ', ')."
}

function Join-MtAnssiAdNote {
    <#
    .SYNOPSIS
    Joins the sentences of a result and gives the note about Maester's credential once.

    .DESCRIPTION
    Each read by the pack brings the same note when Maester was given a credential
    (Get-MtAnssiAdReadContext), and a check can report several reads. Empty sentences are left
    out, and the note stays where it first appears.

    .PARAMETER Note
    The sentences, in order.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Join-MtAnssiAdNote -Note $readNote, $memberNote -Evidence $context.Evidence

    Returns one text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()]
        [string[]] $Note,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $text = @($Note | Where-Object { $_ }) -join ' '
    $state = [pscustomobject]@{ ProtocolEvidence = $Evidence }
    $credential = (Get-MtAnssiAdReadContext -State $state).CredentialNote
    if (-not $credential -or -not $text.Contains($credential)) { return $text }
    $end = $text.IndexOf($credential) + $credential.Length
    return $text.Substring(0, $end) + $text.Substring($end).Replace($credential, '')
}
