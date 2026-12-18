function Get-MtAnssiAdSysvolCommandLocation {
    <#
    .SYNOPSIS
    Tells whether a command has a network path on a SYSVOL or NETLOGON share, judging each path.

    .DESCRIPTION
    Finds every network path of the command, as Get-MtAnssiAdUncLocation does, and judges each on
    its own: the text from the start of the path to the start of the next one, after the text
    before it with the earlier paths made harmless. A path is on SYSVOL when
    Get-MtAnssiAdUncLocation says so with the server of that path trusted: ANSSI names the
    shares, not the servers. Returns 'SYSVOL' when at least one path is, whatever the others are,
    'Unclear' when none is but the share of one starts with SYSVOL or NETLOGON and a space or &
    (the command of a menu entry takes no parameters, but the share may then be a different one;
    & separates commands for cmd.exe, but a share name can hold it), and nothing otherwise.
    Only the share of a path counts, never the file names.

    .PARAMETER Command
    The command of a menu entry.

    .EXAMPLE
    Get-MtAnssiAdSysvolCommandLocation -Command 'cmd /c \\dc1\SYSVOL\a.cmd & \\fs1\x\b.cmd'

    Returns 'SYSVOL'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Command
    )

    $text = $Command -replace '(?i)\\\\[?.]\\UNC\\', '\\'
    $pattern = '(?<!\w)(?<!https?:)(?:\\\\|//)([^\\/\s"<>|:]+)[\\/]([^\\/"<>|\x00-\x1F]*)'
    $path = @([regex]::Matches($text, $pattern, 'IgnoreCase'))
    $unclear = $false
    for ($index = 0; $index -lt $path.Count; $index++) {
        $end = $text.Length
        if ($index + 1 -lt $path.Count) { $end = $path[$index + 1].Index }
        $start = $path[$index].Index
        $prefix = $text.Substring(0, $start) -replace '\\\\|//', '__'
        $server = $path[$index].Groups[1].Value.TrimEnd('.')
        $judged = Get-MtAnssiAdUncLocation -TrustedServer $server `
            -Command ($prefix + $text.Substring($start, $end - $start))
        if ($judged -eq 'SYSVOL') { return 'SYSVOL' }
        if ($path[$index].Groups[2].Value -match '^(?:sysvol|netlogon)[\s&]') { $unclear = $true }
    }
    if ($unclear) { return 'Unclear' }
}
