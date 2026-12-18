function Get-MtAnssiAdSysvolDisplaySpecifier {
    <#
    .SYNOPSIS
    Lists the context menu entries of display specifiers that point to a SYSVOL or NETLOGON share.

    .DESCRIPTION
    Reads the entries with Get-MtAnssiAdDisplaySpecifierScript, which finds every network path of
    a command, and keeps those on a share named SYSVOL or NETLOGON, on any server: ANSSI says
    "sysvol or netlogon shares" and does not limit it to the domain controllers of the forest. The
    servers named in each command are trusted for this question only, so that
    Get-MtAnssiAdUncLocation tells the shares apart.

    Returns Specifier, DistinguishedName, Attribute and Command as the first function does, and
    Location: 'SYSVOL' when every path of the command is on such a share, and 'Unclear' when a
    command holds several paths, one at least on another share, and mentions SYSVOL or NETLOGON:
    one of its paths may be on such a share, and the command is not judged. A command with a path
    on another share only is left out: ANSSI-AD-012 judges it.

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

    $server = '(?<!\w)(?<!https?:)(?:\\\\|//)([^\\/\s"<>|:]+)[\\/]'
    foreach ($entry in @(Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $DisplaySpecifier)) {
        $text = $entry.Command -replace '(?i)\\\\[?.]\\UNC\\', '\\'
        $paths = [regex]::Matches($text, $server, 'IgnoreCase')
        $named = @($paths | ForEach-Object { $_.Groups[1].Value.TrimEnd('.') })
        $location = Get-MtAnssiAdUncLocation -Command $entry.Command -TrustedServer $named
        if ($location -ne 'SYSVOL' -and
            ($paths.Count -lt 2 -or $entry.Command -notmatch '(?i)sysvol|netlogon')) {
            continue
        }
        $entry.Location = if ($location -eq 'SYSVOL') { 'SYSVOL' } else { 'Unclear' }
        $entry
    }
}
