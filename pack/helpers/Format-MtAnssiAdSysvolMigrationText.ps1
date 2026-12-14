function Format-MtAnssiAdSysvolMigrationText {
    <#
    .SYNOPSIS
    Writes the parts of the SYSVOL result that tell where the migration to DFS Replication stands.

    .DESCRIPTION
    Takes the judgement of Get-MtAnssiAdSysvolMigrationFinding and returns Failure (what is
    unfinished, with a table of the domain and the controllers), Unassessed (the values that are no
    migration state) and Pass (what the pass rests on), each empty when it does not apply. Names
    and values come from the directory and go through ConvertTo-MtAnssiAdMarkdownTable or
    Get-MtSafeMarkdown.

    .PARAMETER Finding
    The result of Get-MtAnssiAdSysvolMigrationFinding.

    .PARAMETER Note
    The sentence that says how the pack read the directory (Read-MtAnssiAdSysvolMigration).

    .EXAMPLE
    Format-MtAnssiAdSysvolMigrationText -Finding $finding -Note $read.Note

    Returns Failure, Unassessed and Pass.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Finding,

        [string] $Note
    )

    $parts = [pscustomobject]@{ Failure = ''; Unassessed = ''; Pass = '' }
    if ($Finding.Unfinished.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($Finding.Unfinished) `
            -DomainSource { $null } -Column ([ordered]@{
                'Object'       = { $_.Name }
                'State'        = { $_.State }
                'msDFSR-Flags' = { $_.Value }
            })
        $parts.Failure = 'The migration of SYSVOL replication to DFS Replication is not ' +
        'finished: the File Replication Service (NTFRS) still replicates SYSVOL until the ' +
        'state is Eliminated. Check it with dfsrmig /getmigrationstate and complete the ' +
        'migration.' +
        "`n`n$table"
    }
    if ($Finding.Unassessed.Count -gt 0) {
        $values = @($Finding.Unassessed | ForEach-Object {
                $name = Get-MtSafeMarkdown ([string]$_.Name)
                "${name}: $(Get-MtSafeMarkdown ([string]$_.Value))"
            }) -join '; '
        $parts.Unassessed = "$($Finding.Unassessed.Count) msDFSR-Flags value(s) are no state of " +
        "the SYSVOL migration, so it was not assessed: $values."
    }
    if ($Finding.NoState) {
        $parts.Pass = 'The domain records no migration state (msDFSR-Flags of ' +
        'CN=DFSR-GlobalSettings is empty or 0) and no NTFRS member object remains, so it is ' +
        'taken as created with DFS Replication. A domain whose migration state was removed ' +
        "would pass too. $Note"
    } else {
        $parts.Pass = "The SYSVOL migration is Eliminated: NTFRS no longer replicates SYSVOL. $Note"
    }
    return $parts
}
