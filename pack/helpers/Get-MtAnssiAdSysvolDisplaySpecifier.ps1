function Get-MtAnssiAdSysvolDisplaySpecifier {
    <#
    .SYNOPSIS
    Lists the context menu entries of display specifiers that point to a SYSVOL or NETLOGON share.

    .DESCRIPTION
    Reads the entries with Get-MtAnssiAdDisplaySpecifierScript, which finds every network path of
    a command, and keeps those with a path on a share named SYSVOL or NETLOGON, on any server:
    ANSSI says "sysvol or netlogon shares" and does not limit it to the domain controllers of the
    forest. Each path of a command is judged on its own (Get-MtAnssiAdSysvolCommandLocation).

    Returns Specifier, DistinguishedName, Attribute and Command as the first function does, and
    Location: 'SYSVOL' when a path of the command is on such a share, whatever the other paths are,
    and 'Unclear' when none is but the share of one starts with SYSVOL or NETLOGON and a space or
    &, so that it may be another share. A command with paths on other shares only is left out:
    ANSSI-AD-012 judges it.

    .PARAMETER DisplaySpecifier
    The display specifiers, as Search-MtAnssiAdLdap returns them.

    .EXAMPLE
    Get-MtAnssiAdSysvolDisplaySpecifier -DisplaySpecifier $specifiers

    Returns the entries that point to a SYSVOL or NETLOGON share.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DisplaySpecifier
    )

    foreach ($entry in @(Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $DisplaySpecifier)) {
        $location = Get-MtAnssiAdSysvolCommandLocation -Command $entry.Command
        if (-not $location) { continue }
        $entry.Location = $location
        $entry
    }
}
