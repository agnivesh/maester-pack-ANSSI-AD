function Get-MtAnssiAdDangerousSidHistory {
    <#
    .SYNOPSIS
    Finds the SID history values that are well-known or privileged SIDs.

    .DESCRIPTION
    Checks every SID of every object with Get-MtAnssiAdSidRisk and returns one object for each SID
    that is not the SID of an ordinary migrated account or group. A SID that Get-MtAnssiAdSidRisk
    finds ordinary, but that is the SID of a privileged account or group of the domain (the SIDs in
    PrivilegedSid), has the risk PrivilegedList.

    .PARAMETER Object
    The objects with a SID history, as returned by Get-MtAnssiAdSidHistoryObject.

    .PARAMETER PrivilegedSid
    The SIDs of the privileged accounts and groups of the domain (Get-MtAnssiAdPrivilegedSid).

    .EXAMPLE
    Get-MtAnssiAdDangerousSidHistory -Object $objects

    Returns one object with Type, Name, DistinguishedName, Sid, Risk and LastLogonDate for each
    dangerous SID.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowEmptyCollection()]
        [string[]] $PrivilegedSid = @()
    )

    $privileged = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$PrivilegedSid, [System.StringComparer]::OrdinalIgnoreCase)

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Object) {
        foreach ($sid in $item.SidHistory) {
            $risk = Get-MtAnssiAdSidRisk -Sid $sid
            if ($null -eq $risk -and $privileged.Contains([string]$sid)) {
                $risk = 'PrivilegedList'
            }
            if ($null -eq $risk) { continue }

            $found.Add([PSCustomObject]@{
                    Type              = $item.Type
                    Name              = $item.Name
                    DistinguishedName = $item.DistinguishedName
                    Sid               = $sid
                    Risk              = $risk
                    LastLogonDate     = $item.LastLogonDate
                })
        }
    }

    return $found.ToArray()
}
