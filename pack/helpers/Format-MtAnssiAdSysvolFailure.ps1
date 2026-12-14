function Format-MtAnssiAdSysvolFailure {
    <#
    .SYNOPSIS
    Writes the result of the SYSVOL replication test when it fails.

    .DESCRIPTION
    Puts together what is wrong: the domain controllers without a SYSVOL subscription of the DFS
    Replication service (a table), the unfinished migration to DFS Replication, the migration
    values that could not be assessed, the reason the migration state was not read, and the
    controllers whose distinguished name was not returned.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Missing
    The controllers without a subscription (Get-MtAnssiAdControllerWithoutSysvolDfsr).

    .PARAMETER Unknown
    The controller accounts whose distinguished name was not returned.

    .PARAMETER Migration
    The result of Format-MtAnssiAdSysvolMigrationText, or $null when the state was not read.

    .PARAMETER ReadReason
    Why the migration state could not be read in full, when any part was missing or failed.

    .EXAMPLE
    Format-MtAnssiAdSysvolFailure -Controller $c -Missing $m -Unknown @() -Migration $text

    Returns the text of the failure.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object[]] $Controller,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Missing,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Unknown,
        [AllowNull()] [object] $Migration,
        [string] $ReadReason
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Missing.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable `
            -InputObject @($Missing | Sort-Object -Property { $_.Computer.Name }) `
            -DomainSource { $_.Computer.DistinguishedName } `
            -Column ([ordered]@{
                'Domain controller' = { $_.Computer.Name }
                'Type'              = { $_.Type }
                'Operating system'  = { $_.Computer.OperatingSystem }
            })
        $parts.Add("$($Missing.Count) of $($Controller.Count) domain controllers have no SYSVOL " +
            'DFS Replication subscription, so they do not replicate SYSVOL with DFS Replication. ' +
            'They use the obsolete File Replication Service (NTFRS), which exposes unnecessary ' +
            'administration interfaces and is not supported by recent Windows Server versions, ' +
            "or their replication is broken.`n`n$table")
    }
    if ($Migration.Failure) { $parts.Add($Migration.Failure) }
    if ($Migration.Unassessed) { $parts.Add($Migration.Unassessed) }
    if ($ReadReason) { $parts.Add($ReadReason) }
    if ($Unknown.Count -gt 0) {
        $parts.Add("$($Unknown.Count) of $($Controller.Count) domain controllers could not be " +
            'assessed: their distinguished name was not returned.')
    }
    return $parts -join "`n`n"
}
