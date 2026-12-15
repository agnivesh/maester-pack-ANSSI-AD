function Get-MtAnssiAdPrimaryGroupMap {
    <#
    .SYNOPSIS
    Builds a lookup from group SID to group name for resolving primary group IDs.

    .DESCRIPTION
    Reads the domain SID, forest root status, and collected groups from the Maester AD state and
    returns a hashtable with DomainSid, BySid, and IsForestRoot. Missing Domain or Groups entries
    are tolerated so callers never skip when group names cannot be resolved.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    $map = Get-MtAnssiAdPrimaryGroupMap -State $adState

    Returns a hashtable with DomainSid, BySid, and IsForestRoot.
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
    $rootDomain = if ($null -ne $State -and $null -ne $State.Forest) {
        [string]$State.Forest.RootDomain
    }
    $dnsRoot = if ($null -ne $State -and $null -ne $State.Domain) {
        [string]$State.Domain.DNSRoot
    }
    $isForestRoot = [bool]($rootDomain -and $dnsRoot -and ($rootDomain -eq $dnsRoot))
    $bySid = @{}
    foreach ($group in @($State.Groups)) {
        if ($null -eq $group) { continue }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $group.Sid
        $name = @($group.Name, $group.SamAccountName).Where({ $_ }, 'First')[0]
        if ($sid -and $name) { $bySid[$sid] = [string]$name }
    }
    return @{ DomainSid = $domainSid; BySid = $bySid; IsForestRoot = $isForestRoot }
}
