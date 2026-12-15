function Get-MtAnssiAdPrimaryGroupMap {
    <#
    .SYNOPSIS
    Builds a lookup from group SID to group name for resolving primary group IDs.

    .DESCRIPTION
    Reads the domain SID and the collected groups from the Maester AD state and returns a
    hashtable with DomainSid and BySid. Missing Domain or Groups entries are tolerated so
    callers never skip when group names cannot be resolved.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $map = Get-MtAnssiAdPrimaryGroupMap -State $adState

    Returns a hashtable with DomainSid and BySid.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [object] $State
    )

    $domainSid = if ($null -ne $State -and $null -ne $State.Domain) {
        Get-MtAnssiAdDomainSid -Domain $State.Domain
    }
    $bySid = @{}
    foreach ($group in @($State.Groups)) {
        if ($null -eq $group) { continue }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $group.Sid
        $name = @($group.Name, $group.SamAccountName).Where({ $_ }, 'First')[0]
        if ($sid -and $name) { $bySid[$sid] = [string]$name }
    }
    return @{ DomainSid = $domainSid; BySid = $bySid }
}
