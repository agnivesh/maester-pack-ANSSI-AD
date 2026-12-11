function Get-MtAnssiAdDisplaySpecifierScript {
    <#
    .SYNOPSIS
    Lists the context menu entries of display specifiers that run a program from a file share.

    .DESCRIPTION
    A static context menu value has the form <order>,<menu text>,<command>. Returns one object
    per adminContextMenu or shellContextMenu value whose command holds a network path anywhere
    (Get-MtAnssiAdUncLocation), with Specifier (the display specifier name and its locale),
    DistinguishedName, Attribute, Command and Location: 'SYSVOL' when every path is on SYSVOL or
    NETLOGON of a trusted server, 'File server' otherwise. Commands that are COM class IDs or
    local paths are left out.

    .PARAMETER DisplaySpecifier
    The display specifiers, as Search-MtAnssiAdLdap returns them: DistinguishedName and an
    Attribute table with name, adminContextMenu and shellContextMenu.

    .PARAMETER TrustedServer
    The servers whose SYSVOL and NETLOGON shares belong to the forest (Get-MtAnssiAdSysvolServer).

    .EXAMPLE
    Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $specifiers -TrustedServer $servers

    Returns the entries that run a program from a file share.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DisplaySpecifier,

        [AllowEmptyCollection()]
        [string[]] $TrustedServer = @()
    )

    foreach ($specifier in $DisplaySpecifier) {
        $dn = [string]$specifier.DistinguishedName
        $name = [string]@($specifier.Attribute['name'])[0]
        if ($dn -match ',CN=([0-9A-Fa-f]+),CN=DisplaySpecifiers,') { $name += " ($($Matches[1]))" }
        $values = @($specifier.Attribute['adminContextMenu'] |
                ForEach-Object { , @('adminContextMenu', $_) }) +
        @($specifier.Attribute['shellContextMenu'] | ForEach-Object { , @('shellContextMenu', $_) })
        foreach ($pair in $values) {
            $command = (([string]$pair[1]) -split ',', 3)[-1].Trim()
            $location = Get-MtAnssiAdUncLocation -Command $command -TrustedServer $TrustedServer
            if (-not $location) { continue }
            [PSCustomObject]@{
                Specifier         = $name
                DistinguishedName = $dn
                Attribute         = $pair[0]
                Command           = $command
                Location          = $location
            }
        }
    }
}
