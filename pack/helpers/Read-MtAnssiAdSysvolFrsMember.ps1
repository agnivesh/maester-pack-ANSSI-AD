function Read-MtAnssiAdSysvolFrsMember {
    <#
    .SYNOPSIS
    Counts the NTFRS member objects below the SYSVOL replica set, or returns a read failure.

    .DESCRIPTION
    Checks whether the NTFRS SYSVOL replica set was returned in the replica search and reads its
    child member objects, returning Count and Reason.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Replica
    The result of Read-MtAnssiAdObject for the NTFRS replica sets.

    .PARAMETER ReplicaDn
    The distinguished name of the SYSVOL NTFRS replica set.

    .EXAMPLE
    Read-MtAnssiAdSysvolFrsMember -State $adState -Replica $replica -ReplicaDn $replicaDn

    Returns Count and Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $State,
        [Parameter(Mandatory)] [object] $Replica,
        [Parameter(Mandatory)] [string] $ReplicaDn
    )

    if ($Replica.Reason) { return [pscustomobject]@{ Count = 0; Reason = $Replica.Reason } }
    if (@($Replica.Row | Where-Object { $_.DistinguishedName -eq $ReplicaDn }).Count -eq 0) {
        return [pscustomobject]@{ Count = 0; Reason = $null }
    }
    $members = Read-MtAnssiAdObject -State $State -Subject 'NTFRS member objects' `
        -SearchBase $ReplicaDn -Attribute 'name'
    if ($members.Reason) { return [pscustomobject]@{ Count = 0; Reason = $members.Reason } }
    $count = @($members.Row | Where-Object { $_.DistinguishedName -ne $ReplicaDn }).Count
    return [pscustomobject]@{ Count = $count; Reason = $null }
}
