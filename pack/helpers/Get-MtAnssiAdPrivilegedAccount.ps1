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
    its members were not checked. It is empty in the forest root domain.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain, Users, Computers and Groups
    categories.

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

    $result = [pscustomobject]@{
        Reason = $null; Account = @(); Unresolved = @(); UnknownPrimaryGroup = 0
        Gap = @()
        Complete = $false; ReadNote = ''; Index = $null; MemberMap = @{}; DomainSid = ''
        NoMember = $null; HiddenCount = @{}; PrimaryGroup = @{}; Group = @()
        EmptyNote = ''; RootNote = Format-MtAnssiAdForestRootNote -Domain $State.Domain
    }
    $result.Reason = Get-MtAnssiAdRodcStateReason -State $State `
        -Name 'Users', 'Computers', 'Groups'
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $map = Read-MtAnssiAdGroupMemberMap -State $State
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The members of the groups and the primary groups of the users' `
            -SafeIdentity $context.SafeIdentity
        return $result
    }

    $result.DomainSid = [string]$State.Domain.DomainSID.Value
    $result.Index = Get-MtAnssiAdDirectoryIndex -User $State.Users -Computer $State.Computers `
        -Group $State.Groups -PrimaryGroup $map.PrimaryGroup -DomainSid $result.DomainSid
    $result.MemberMap = $map.Member
    $result.NoMember = $map.NoMember
    $result.HiddenCount = $map.HiddenCount
    $result.PrimaryGroup = $map.PrimaryGroup
    $result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The members of the groups and the primary groups of the users'
    return Complete-MtAnssiAdPrivilegedAccount -Result $result -State $State
}
