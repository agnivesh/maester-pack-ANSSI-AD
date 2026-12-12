function Get-MtAnssiAdRodcNeverRevealGap {
    <#
    .SYNOPSIS
    Finds the groups that the never-reveal list of each read-only domain controller lacks.

    .DESCRIPTION
    The msDS-NeverRevealGroup list of a read-only domain controller (RODC) names the accounts
    whose secrets it must never cache. ANSSI asks that it holds at least Administrators
    (S-1-5-32-544), Server Operators (S-1-5-32-549), Account Operators (S-1-5-32-548), Backup
    Operators (S-1-5-32-551) and the Denied RODC Password Replication Group (domain RID 572).
    Only direct entries count.

    Each required group is found among the collected groups by its SID, and its distinguished
    name is looked for in the list, without regard to case. Returns one object per RODC with
    Name, DistinguishedName, Read (whether the search returned the RODC), Missing (the required
    groups absent from the list) and Unknown (the required groups that were not found among the
    collected groups, so the test cannot tell whether the list holds them).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-NeverRevealGroup.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Get-MtAnssiAdRodcNeverRevealGap -Controller $rodcs -Row $rows -Group $groups -DomainSid $sid

    Returns one object per RODC.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $dnBySid = @{}
    foreach ($entry in (Get-MtAnssiAdSidByDn -Group $Group).GetEnumerator()) {
        $dnBySid[$entry.Value.Sid] = $entry.Key
    }
    $required = foreach ($pair in @(
            @('S-1-5-32-544', 'Administrators'), @('S-1-5-32-549', 'Server Operators'),
            @('S-1-5-32-548', 'Account Operators'), @('S-1-5-32-551', 'Backup Operators'),
            @("$DomainSid-572", 'Denied RODC Password Replication Group'))) {
        [pscustomobject]@{ Name = $pair[1]; Dn = $dnBySid[$pair[0]] }
    }
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $listed = @{}
        if ($null -ne $read) {
            foreach ($dn in $read.Attribute['msDS-NeverRevealGroup']) {
                $listed[[string]$dn] = $true
            }
        }
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Read              = $null -ne $read
            Missing           = @($required | Where-Object { $_.Dn -and -not $listed[$_.Dn] } |
                    ForEach-Object { $_.Name })
            Unknown           = @($required | Where-Object { -not $_.Dn } |
                    ForEach-Object { $_.Name })
        }
    }
}
