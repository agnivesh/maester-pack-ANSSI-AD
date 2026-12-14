function Get-MtAnssiAdSysvolMigrationFinding {
    <#
    .SYNOPSIS
    Judges the state of the SYSVOL migration from NTFRS to DFS Replication.

    .DESCRIPTION
    dfsrmig stores the global state of the migration in msDFSR-Flags of
    CN=DFSR-GlobalSettings,CN=System: Start 0, Prepared 16, Redirected 32, Eliminated 48. The local
    state of each domain controller is the msDFSR-Flags of its CN=DFSR-LocalSettings: the same
    values, and the transition states Preparing 64, Waiting for initial sync 80, Redirecting 96,
    Eliminating 112, Undo redirecting 128 and Undo preparing 144. NTFRS still replicates SYSVOL
    in every state but Eliminated (Microsoft: Verifying the State of SYSVOL Migration).

    A global value of 16 or 32, and a local value other than 0 and 48 that is a migration state,
    are unfinished. A global value of 0 or none is no recorded migration: a domain created with
    DFS Replication never held one, so it is judged by the member objects NTFRS leaves below
    CN=File Replication Service (documented as present until Eliminated). With members it is
    unfinished; without, NoState is set so that the caller states that the pass rests on it.
    A local 0 or none is not judged: the class is shared by every replication group. A value that
    is no migration state is Unassessed: it is never taken for a pass.

    .PARAMETER GlobalFlag
    The msDFSR-Flags text of the global settings, or nothing.

    .PARAMETER Local
    The controllers, each with Name and Value (the msDFSR-Flags text of its local settings).

    .PARAMETER FrsMemberCount
    The number of NTFRS member objects of the SYSVOL replica set.

    .EXAMPLE
    Get-MtAnssiAdSysvolMigrationFinding -GlobalFlag '16' -Local @() -FrsMemberCount 2

    Returns one unfinished entry: the domain is Prepared.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string] $GlobalFlag,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Local = @(),

        [int] $FrsMemberCount = 0
    )

    $states = @{
        '16' = 'Prepared'; '32' = 'Redirected'; '64' = 'Preparing'
        '80' = 'Waiting for initial sync'; '96' = 'Redirecting'; '112' = 'Eliminating'
        '128' = 'Undo redirecting'; '144' = 'Undo preparing'
    }
    $unfinished = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[object]]::new()
    $noState = $false

    $text = "$GlobalFlag".Trim()
    if ($text -in '', '0') {
        if ($FrsMemberCount -gt 0) {
            $unfinished.Add([pscustomobject]@{ Name = 'the domain'; Value = $text
                    State = "no migration state, $FrsMemberCount NTFRS member objects remain" })
        } else { $noState = $true }
    } elseif ($text -in '16', '32') {
        $unfinished.Add([pscustomobject]@{ Name = 'the domain'; Value = $text
                State = $states[$text] })
    } elseif ($text -ne '48') {
        $unassessed.Add([pscustomobject]@{ Name = 'the domain'; Value = $text })
    }

    foreach ($item in @($Local)) {
        $value = "$($item.Value)".Trim()
        if ($value -in '', '0', '48') { continue }
        if ($states.ContainsKey($value)) {
            $unfinished.Add([pscustomobject]@{ Name = $item.Name; Value = $value
                    State = $states[$value] })
        } else {
            $unassessed.Add([pscustomobject]@{ Name = $item.Name; Value = $value })
        }
    }

    return [pscustomobject]@{
        Unfinished = $unfinished.ToArray()
        Unassessed = $unassessed.ToArray()
        NoState    = $noState
    }
}
