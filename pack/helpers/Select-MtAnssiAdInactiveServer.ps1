function Select-MtAnssiAdInactiveServer {
    <#
    .SYNOPSIS
    Classifies server computer accounts as inactive, active, or unreadable.

    .DESCRIPTION
    Evaluates enabled server computer accounts against the inactivity cutoff. When at least one
    server in the directory has a LastLogonDate value, an absent LastLogonDate on another server
    is treated as never having authenticated rather than unreadable: it falls back to
    PasswordLastSet (then Created) and marks the server inactive if older than the cutoff or absent.
    When no server has LastLogonDate, accounts missing LastLogonDate are treated as unreadable.
    Accounts whose Enabled state is null are always treated as unreadable.

    .PARAMETER Server
    The server computer objects returned by Get-MtAnssiAdServer.

    .PARAMETER Cutoff
    Servers whose last logon (or fallback timestamp when never logged on) is before this UTC
    date are reported as inactive.

    .EXAMPLE
    Select-MtAnssiAdInactiveServer -Server $servers -Cutoff $cutoff

    Returns EnabledCount, Inactive, Unread, and LogonReadable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]] $Server,

        [Parameter(Mandatory)]
        [datetime] $Cutoff
    )

    $logonReadable = @($Server | Where-Object { $null -ne $_.LastLogonDate }).Count -gt 0
    $enabledCount = 0
    $inactive = [System.Collections.Generic.List[object]]::new()
    $unread = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Server) {
        if ($item.Enabled -eq $false) { continue }
        if ($null -eq $item.Enabled) { $unread.Add($item); continue }
        $enabledCount++
        $date = $item.LastLogonDate
        if ($null -eq $date -and -not $logonReadable) { $unread.Add($item); continue }
        $effective = $date ?? $item.PasswordLastSet ?? $item.Created ?? [datetime]::MinValue
        if ($effective -lt $Cutoff) {
            $inactive.Add([PSCustomObject]@{ Computer = $item; Date = $date })
        }
    }

    return [PSCustomObject]@{
        EnabledCount  = $enabledCount
        Inactive      = $inactive.ToArray()
        Unread        = $unread.ToArray()
        LogonReadable = $logonReadable
    }
}
