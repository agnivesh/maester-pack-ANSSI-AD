function Get-MtAnssiAdUncLocation {
    <#
    .SYNOPSIS
    Tells whether a command runs something from a file share, and from which kind.

    .DESCRIPTION
    Finds every network path in the command, wherever it stands: \\server\share or
    //server/share, alone, in quotes or as the argument of an interpreter such as wscript.exe,
    cmd /c or powershell -File. A web address (https://...) and the local device paths \\?\ and
    \\.\ are not network paths.

    Returns 'SYSVOL' when every path is on the SYSVOL or NETLOGON share of a trusted server (a
    trailing dot of the server name aside), 'File server' when one path is on any other share or
    server, and $null when the command holds no network path.

    .PARAMETER Command
    The command, for example the third field of a context menu entry.

    .PARAMETER TrustedServer
    The names of the servers whose SYSVOL and NETLOGON shares belong to the forest
    (Get-MtAnssiAdSysvolServer). Names are compared without regard to case.

    .EXAMPLE
    Get-MtAnssiAdUncLocation -Command 'wscript.exe \\fs1\tools\reset.vbs' -TrustedServer $servers

    Returns 'File server'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Command,

        [AllowEmptyCollection()]
        [string[]] $TrustedServer = @()
    )

    $pattern = '(?<![\w:])(?:\\\\|//)([^\\/\s"''<>|]+)[\\/]([^\\/\s"''<>|]+)'
    $location = $null
    foreach ($match in [regex]::Matches($Command, $pattern)) {
        $server = $match.Groups[1].Value.TrimEnd('.')
        if ($server -in '?', '') { continue }
        $isSysvol = $match.Groups[2].Value -in 'SYSVOL', 'NETLOGON'
        if (-not $isSysvol -or $server -notin $TrustedServer) { return 'File server' }
        $location = 'SYSVOL'
    }
    return $location
}
