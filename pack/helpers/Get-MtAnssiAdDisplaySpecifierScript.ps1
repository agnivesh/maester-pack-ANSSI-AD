function Get-MtAnssiAdDisplaySpecifierScript {
    <#
    .SYNOPSIS
    Lists the context menu entries of display specifiers that run a program from a file share.

    .DESCRIPTION
    A static context menu value has the form <order>,<menu text>,<command>. Returns one object
    per adminContextMenu or shellContextMenu value whose command is a UNC path
    (\\server\share\..., in quotes or not), with Specifier (the display specifier name and its
    locale), DistinguishedName, Attribute, Command and Location: 'SYSVOL' when the share is
    SYSVOL or NETLOGON, 'File server' otherwise. Commands that are COM class IDs or local paths
    are left out.

    .PARAMETER DisplaySpecifier
    The display specifiers, as Search-MtAnssiAdLdap returns them: DistinguishedName and an
    Attribute table with name, adminContextMenu and shellContextMenu.

    .EXAMPLE
    Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $specifiers

    Returns the entries that run a program from a file share.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $DisplaySpecifier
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
            if ($command -notmatch '^"?\\\\[^\\"]+\\([^\\"]+)') { continue }
            $location = 'File server'
            if ($Matches[1] -in 'SYSVOL', 'NETLOGON') { $location = 'SYSVOL' }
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
