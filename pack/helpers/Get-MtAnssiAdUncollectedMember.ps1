function Get-MtAnssiAdUncollectedMember {
    <#
    .SYNOPSIS
    Returns the users the pack read in a privileged group that Maester did not return.

    .DESCRIPTION
    The pack reads the users itself, and can run as another identity than the credential Maester
    was given, so it can see a user that Maester could not read. Such a user, when its primary
    group is one of the groups walked, is privileged but has no data to judge. Returns one object
    for each that is not among the unresolved members yet, with DistinguishedName and Group, to
    add to them, which makes the list of privileged accounts incomplete. A user whose primary
    group was not read is counted by Measure-MtAnssiAdUnknownPrimaryUser. A user missing from the
    other side, collected by Maester but not read by the pack, counts as a user whose primary
    group was not read.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, PrimaryGroup, Group,
    Unresolved and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdUncollectedMember -Result $result

    Returns the users, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    $nameBySid = @{}
    foreach ($dn in $Result.Group) {
        $entry = $Result.Index.ByDn[$dn]
        if ($entry.Sid) { $nameBySid[$entry.Sid] = [string]$entry.Item.Name }
    }
    $reported = @($Result.Unresolved | ForEach-Object { $_.DistinguishedName })
    foreach ($dn in $Result.PrimaryGroup.Keys) {
        $name = $nameBySid["$($Result.DomainSid)-$($Result.PrimaryGroup[$dn])"]
        if ($name -and -not $Result.Index.ByDn.ContainsKey($dn) -and $dn -notin $reported) {
            [pscustomobject]@{ DistinguishedName = $dn; Group = @($name) }
        }
    }
}
