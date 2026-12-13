function Get-MtAnssiAdProtectedGroupMember {
    <#
    .SYNOPSIS
    Lists the privileged accounts that are members of a privileged group through member links.

    .DESCRIPTION
    Every privileged group of ANSSI is also a group that AdminSDHolder protects (Microsoft,
    "Appendix C: Protected Accounts and Groups in Active Directory"), and Active Directory sets
    adminCount to 1 on the accounts that are members of one, directly or through nested
    groups. Returns the privileged accounts of Get-MtAnssiAdPrivilegedAccount that are reached
    through at least one member link; an account reached only through its primary group is left
    out, since the protection follows the member attribute.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdProtectedGroupMember -Privileged $privileged

    Returns the accounts, each with DistinguishedName, Kind, Item, Group and Link.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    return @($Privileged.Account | Where-Object { $_.Link -contains 'Member' })
}
