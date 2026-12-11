function Get-MtAnssiAdUncLocation {
    <#
    .SYNOPSIS
    Tells whether a command runs something from a file share, and from which kind.

    .DESCRIPTION
    Finds every network path in the command, wherever it stands: \\server\share or
    //server/share, alone, in quotes or as the argument of an interpreter such as wscript.exe,
    cmd /c or powershell -File. A web address (https://...) and the local device paths \\?\ and
    \\.\ are not network paths.

    Returns 'File server' when one path is on a share other than SYSVOL or NETLOGON, 'SYSVOL'
    when every path is on SYSVOL or NETLOGON, and $null when the command holds no network path.

    .PARAMETER Command
    The command, for example the third field of a context menu entry.

    .EXAMPLE
    Get-MtAnssiAdUncLocation -Command 'C:\Windows\System32\wscript.exe \\fs1\tools\reset.vbs'

    Returns 'File server'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Command
    )

    $pattern = '(?<![\w:])(?:\\\\|//)([^\\/\s"''<>|]+)[\\/]([^\\/\s"''<>|]+)'
    $location = $null
    foreach ($match in [regex]::Matches($Command, $pattern)) {
        if ($match.Groups[1].Value -in '?', '.') { continue }
        if ($match.Groups[2].Value -notin 'SYSVOL', 'NETLOGON') { return 'File server' }
        $location = 'SYSVOL'
    }
    return $location
}
