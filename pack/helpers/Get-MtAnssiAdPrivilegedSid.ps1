function Get-MtAnssiAdPrivilegedSid {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged accounts and groups of the domain.

    .DESCRIPTION
    Takes the privileged accounts and the groups walked from the result of
    Get-MtAnssiAdPrivilegedAccount and returns their SIDs, read from its index. An object whose SID
    was not read, or that the index does not hold, is left out. Each SID is returned once.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedSid -Privileged $privileged

    Returns the SIDs, such as S-1-5-21-1-2-3-1104.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged
    )

    $byDn = $Privileged.Index.ByDn
    $found = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $byDn) { return [string[]]@() }

    $names = @(@($Privileged.Account | ForEach-Object { [string]$_.DistinguishedName }) +
        @($Privileged.Group | ForEach-Object { [string]$_ }))
    foreach ($name in $names) {
        $sid = [string]$byDn[$name].Sid
        if ($sid) { $null = $found.Add($sid) }
    }
    return [string[]]@($found)
}
