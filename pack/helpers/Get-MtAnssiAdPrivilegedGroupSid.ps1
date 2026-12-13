function Get-MtAnssiAdPrivilegedGroupSid {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged groups of ANSSI.

    .DESCRIPTION
    ANSSI's checklist defines the privileged groups as the administrator and operator groups
    that have, or can give themselves, full control over the forest: Administrators
    (S-1-5-32-544), Domain Controllers (RID 516), Schema Admins (518), Enterprise Admins (519),
    Domain Admins (512), Key Admins (526), Enterprise Key Admins (527), Account Operators
    (S-1-5-32-548), Server Operators (S-1-5-32-549), Backup Operators (S-1-5-32-551) and Print
    Operators (S-1-5-32-550). Groups are named by SID, never by name, which a language or an
    administrator can change.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedGroupSid -DomainSid 'S-1-5-21-1-2-3'

    Returns the eleven SIDs.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $builtIn = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
    $domain = @(512, 516, 518, 519, 526, 527) | ForEach-Object { "$DomainSid-$_" }
    return [string[]]@($builtIn + $domain)
}
