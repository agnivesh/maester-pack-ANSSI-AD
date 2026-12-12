function Get-MtAnssiAdUnreadCoreGroup {
    <#
    .SYNOPSIS
    Returns Administrators and Domain Admins when the read returned them without members.

    .DESCRIPTION
    Active Directory leaves out an attribute the identity cannot read, so a group returned
    without member is either empty or unreadable. Most privileged groups are empty by default,
    and are taken as empty. Administrators and Domain Admins are not: they always hold the
    built-in Administrator account or Domain Admins unless an administrator removed them, so a
    missing member list there more likely means the identity cannot read it. Returns one object
    per such group, with DistinguishedName and Group (its name), to add to the unresolved
    members, which makes the list of privileged accounts incomplete. Schema Admins and Enterprise
    Admins are left out: ANSSI asks that they be empty (Get-MtAnssiAdEmptyForestGroupNote).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, NoMember and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdUnreadCoreGroup -Result $result

    Returns the groups, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    if ($null -eq $Result.NoMember) { return @() }
    foreach ($sid in 'S-1-5-32-544', "$($Result.DomainSid)-512") {
        $entry = $Result.Index.BySid[$sid]
        $dn = [string]$entry.Item.DistinguishedName
        if ($dn -and $Result.NoMember.Contains($dn)) {
            [pscustomobject]@{ DistinguishedName = $dn; Group = @([string]$entry.Item.Name) }
        }
    }
}
