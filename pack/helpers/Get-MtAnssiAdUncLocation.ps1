function Get-MtAnssiAdUncLocation {
    <#
    .SYNOPSIS
    Tells whether a command runs something from a file share, and from which kind.

    .DESCRIPTION
    Finds every network path in the command, wherever it stands: \\server\share or
    //server/share, alone, in quotes or as the argument of an interpreter such as wscript.exe,
    cmd /c or powershell -File. The command is run with ShellExecute, which also opens file: URLs
    and long UNC paths: file://server/share, file:\\server\share and file:///\\server\share hold
    the path as it is, and \\?\UNC\server\share and \\.\UNC\server\share are read as
    \\server\share first. An http: or https: address, a local path or file: URL (a server name
    cannot hold a colon, so C: is not one) and the device paths \\?\C:\ and \\.\pipe are not
    network paths; any other address with a server, such as ftp://, is.

    A share name may hold spaces and apostrophes (MS-FSCC 2.1.6), so it is read up to the next \
    or /, double quote, <, >, | or control character, in quotes or not: the command of a static
    context menu item takes no parameters and may hold spaces (Microsoft, "Registering a Static
    Context Menu Item"). "\\dc1\SYSVOL backup\x.vbs" is on the share 'SYSVOL backup', and
    \\dc1\SYSVOL x (a space after the share name) on 'SYSVOL x'. Only the exact names SYSVOL and
    NETLOGON are trusted.

    Outside quotes, the name also ends at white space before the end of the command, before a
    character that a share name cannot hold (" / [ ] : | < > + = ; , * ?, MS-FSCC 2.1.6), or
    before &, which separates commands for cmd.exe: pushd \\dc1\NETLOGON && run.cmd and
    \\dc1\NETLOGON /x are on NETLOGON. A share name can hold &, so when the path starts the
    command, and no interpreter reads it, & does not end it.

    An apostrophe is part of a name, not a quotation mark: a NetBIOS computer name may hold one
    (Microsoft, "Naming conventions in Active Directory"), and a share name too. So '\\dc1\SYSVOL'
    in single quotes, with nothing after the share, is on the share "SYSVOL'", not on SYSVOL;
    '\\dc1\SYSVOL\x.ps1' in single quotes is on SYSVOL.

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

    $text = $Command -replace '(?i)\\\\[?.]\\UNC\\', '\\'
    $pattern = '(?<!\w)(?<!https?:)(?:\\\\|//)([^\\/\s"<>|:]+)[\\/]([^\\/"<>|\x00-\x1F]+)'
    $location = $null
    foreach ($match in [regex]::Matches($text, $pattern, 'IgnoreCase')) {
        $server = $match.Groups[1].Value.TrimEnd('.')
        if ($server -in '?', '') { continue }
        $before = $text.Substring(0, $match.Index)
        $end = '(?=[\\/"<>|\x00-\x1F]|$)'
        if ($before -notmatch '"[^\s"]*$') {
            $next = '"/\[\]:|<>+=;,*?'
            if ($before.TrimStart() -match '\s') { $next += '&' }
            $end = "(?=[\\/`"<>|\x00-\x1F]|\s*$|\s+[$next])"
        }
        $isSysvol = $text.Substring($match.Groups[2].Index) -match "^(SYSVOL|NETLOGON)$end"
        if (-not $isSysvol -or $server -notin $TrustedServer) { return 'File server' }
        $location = 'SYSVOL'
    }
    return $location
}
