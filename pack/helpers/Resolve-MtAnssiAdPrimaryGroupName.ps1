function Resolve-MtAnssiAdPrimaryGroupName {
    <#
    .SYNOPSIS
    Resolves a primaryGroupID to its group name.

    .DESCRIPTION
    Looks up <DomainSid>-<PrimaryGroupId> in the group map built by
    Get-MtAnssiAdPrimaryGroupMap, falls back to well-known domain group RIDs when the group is
    absent or Groups was not collected, and returns 'Unknown' when it cannot be resolved.

    .PARAMETER PrimaryGroupId
    The primaryGroupID integer or text value.

    .PARAMETER GroupMap
    The lookup returned by Get-MtAnssiAdPrimaryGroupMap.

    .EXAMPLE
    Resolve-MtAnssiAdPrimaryGroupName -PrimaryGroupId 512 -GroupMap $map

    Returns 'Domain Admins'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $PrimaryGroupId,

        [AllowNull()]
        [hashtable] $GroupMap
    )

    $id = 0
    if (-not [int]::TryParse([string]$PrimaryGroupId, [ref]$id)) { return 'Unknown' }

    if ($null -ne $GroupMap -and $GroupMap.DomainSid -and $GroupMap.BySid) {
        $sid = "$($GroupMap.DomainSid)-$id"
        if ($GroupMap.BySid.ContainsKey($sid)) { return $GroupMap.BySid[$sid] }
    }

    $wellKnown = @{
        498 = 'Enterprise Read-only Domain Controllers'
        512 = 'Domain Admins'
        513 = 'Domain Users'
        514 = 'Domain Guests'
        515 = 'Domain Computers'
        516 = 'Domain Controllers'
        517 = 'Cert Publishers'
        518 = 'Schema Admins'
        519 = 'Enterprise Admins'
        520 = 'Group Policy Creator Owners'
        521 = 'Read-only Domain Controllers'
        522 = 'Cloneable Domain Controllers'
        525 = 'Protected Users'
        526 = 'Key Admins'
        527 = 'Enterprise Key Admins'
        553 = 'RAS and IAS Servers'
        571 = 'Allowed RODC Password Replication Group'
        572 = 'Denied RODC Password Replication Group'
    }
    $forestRootOnly = @(498, 518, 519)
    $isForestRoot = $null -ne $GroupMap -and $GroupMap.IsForestRoot -eq $true
    if ($wellKnown.ContainsKey($id) -and ($isForestRoot -or $id -notin $forestRootOnly)) {
        return $wellKnown[$id]
    }
    return 'Unknown'
}
