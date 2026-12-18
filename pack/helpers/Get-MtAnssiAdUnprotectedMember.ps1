function Get-MtAnssiAdUnprotectedMember {
    <#
    .SYNOPSIS
    Finds the accounts of default groups with wide privileges that are in no protected group.

    .DESCRIPTION
    Microsoft's "Active Directory security groups" gives, for each default group, whether
    adminSDHolder protects it. Two default groups that are not protected give wide authority, and
    are the groups of this test: Group Policy Creator Owners (RID 520), "authorized to create,
    edit, and delete Group Policy Objects in the domain", and Hyper-V Administrators
    (S-1-5-32-578), "complete and unrestricted access to all the features in Hyper-V". The
    protected groups are those of Microsoft's "Appendix C: Protected Accounts and Groups in
    Active Directory": Administrators, Account Operators, Backup Operators, Print Operators,
    Server Operators, Replicator, Domain Admins, Domain Controllers, Enterprise Admins, Schema
    Admins, Read-only Domain Controllers, Key Admins and Enterprise Key Admins. Groups are named
    by SID, never by name.

    Returns Finding (the accounts that a default group reaches, directly or through nested
    groups or primary groups, and that no protected group reaches, each with Group, the names of
    the default groups), Unresolved (members of the default groups that could not be followed,
    the accounts that look unprotected when Replicator or Read-only Domain Controllers was not
    returned, since that group may protect them, and Group Policy Creator Owners itself when it
    came back without members although Windows
    always puts the built-in Administrator in it), Additional (members of Replicator and
    Read-only Domain Controllers, which the privileged list does not walk, that could not be
    followed), Absent (the default groups not found among the groups Maester returned) and Note,
    the sentences about groups that hide members (found only by memberOf) and about Hyper-V
    Administrators when it is not among the groups. Accounts that look unprotected become
    Unresolved when Replicator or Read-only Domain Controllers hides members, as when it is
    missing.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with Index, MemberMap, NoMember and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdUnprotectedMember -Privileged $privileged

    Returns the accounts of Group Policy Creator Owners that are in no protected group.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged
    )

    $domain = $Privileged.DomainSid
    $default = @('S-1-5-32-578', "$domain-520")
    $protected = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550',
        'S-1-5-32-551', 'S-1-5-32-552') + @(512, 516, 518, 519, 521, 526, 527 |
            ForEach-Object { "$domain-$_" })
    $found = @($default | Where-Object { $Privileged.Index.BySid[$_] })
    $reach = Resolve-MtAnssiAdPrivilegedClosure -MemberMap $Privileged.MemberMap `
        -Index $Privileged.Index -RootGroup @($found | ForEach-Object {
            $Privileged.Index.BySid[$_].Item })
    $shield = Resolve-MtAnssiAdPrivilegedClosure -MemberMap $Privileged.MemberMap `
        -Index $Privileged.Index -RootGroup @($protected | Where-Object {
            $Privileged.Index.BySid[$_] } | ForEach-Object { $Privileged.Index.BySid[$_].Item })

    $extra = Resolve-MtAnssiAdPrivilegedClosure -MemberMap $Privileged.MemberMap `
        -Index $Privileged.Index -RootGroup @('S-1-5-32-552', "$domain-521" | Where-Object {
            $Privileged.Index.BySid[$_] } | ForEach-Object { $Privileged.Index.BySid[$_].Item })
    $covered = @($shield.Account | ForEach-Object { $_.DistinguishedName })
    $unresolved = @($reach.Unresolved)
    $creators = $Privileged.Index.BySid["$domain-520"]
    if ($creators -and $Privileged.NoMember -and
        $Privileged.NoMember.Contains([string]$creators.Item.DistinguishedName)) {
        $unresolved += [pscustomobject]@{
            DistinguishedName = [string]$creators.Item.DistinguishedName; Group = @() }
    }
    $finding = @($reach.Account | Where-Object { $_.DistinguishedName -notin $covered })
    if (@('S-1-5-32-552', "$domain-521" | Where-Object { -not $Privileged.Index.BySid[$_] })) {
        $unresolved += $finding
        $finding = @()
    }
    $hiddenProtected = Format-MtAnssiAdHiddenMemberGap -Privileged $Privileged `
        -Group @($extra.Group)
    if ($hiddenProtected) {
        $unresolved += $finding
        $finding = @()
    }
    $absentNote = ''
    if ('S-1-5-32-578' -notin $found) {
        $absentNote = 'Hyper-V Administrators was not among the groups, so its members were ' +
            'not assessed. Windows has the group from Windows Server 2012: a domain that never ' +
            'had a Windows Server 2012 domain controller does not have it.'
    }
    return [pscustomobject]@{
        Finding    = $finding
        Unresolved = $unresolved
        Additional = @($extra.Unresolved)
        Absent     = @($default | Where-Object { $_ -notin $found })
        Note       = @($hiddenProtected, $absentNote, (Format-MtAnssiAdHiddenMemberGap `
                    -Privileged $Privileged -Group @($reach.Group))) -ne '' -join ' '
    }
}
