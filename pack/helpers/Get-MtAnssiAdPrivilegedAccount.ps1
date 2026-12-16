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
