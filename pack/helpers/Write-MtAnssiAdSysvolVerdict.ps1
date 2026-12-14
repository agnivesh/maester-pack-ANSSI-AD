function Write-MtAnssiAdSysvolVerdict {
    <#
    .SYNOPSIS
    Writes the result of the SYSVOL replication test and returns its verdict.

    .DESCRIPTION
    Fails when a domain controller has no SYSVOL subscription of the DFS Replication service or the
    migration from NTFRS to DFS Replication is not finished (Get-MtAnssiAdSysvolMigrationFinding).
    Otherwise skips when the migration state was not read or holds a value that is no state, and
    passes when every controller has a subscription and the migration is Eliminated or was never
    recorded (the result says which).

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Missing
    The controllers without a subscription.

    .PARAMETER Unknown
    The controller accounts whose distinguished name was not returned.

    .PARAMETER Read
    The result of Read-MtAnssiAdSysvolMigration.

    .EXAMPLE
    Write-MtAnssiAdSysvolVerdict -Controller $c -Missing $m -Unknown @() -Read $read

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object[]] $Controller,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Missing,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Unknown,
        [Parameter(Mandatory)] [object] $Read
    )

    $judged = Get-MtAnssiAdSysvolMigrationFinding -GlobalFlag $Read.GlobalFlag `
        -Local $Read.Local -FrsMemberCount $Read.FrsMemberCount
    $migration = Format-MtAnssiAdSysvolMigrationText -Finding $judged -Note $Read.Note

    if ($Missing.Count -gt 0 -or $migration.Failure) {
        Add-MtTestResultDetail -Result (Format-MtAnssiAdSysvolFailure -Controller $Controller `
                -Missing $Missing -Unknown $Unknown -Migration $migration -ReadReason $Read.Reason)
        return $false
    }
    if ($Unknown.Count -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($Unknown.Count) of $($Controller.Count) domain controllers could not be " +
            'assessed: their distinguished name was not returned.')
        return $null
    }
    if ($Read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($Read.Reason) The SYSVOL subscriptions exist, but without the migration state " +
            'the test cannot tell whether NTFRS still replicates SYSVOL.')
        return $null
    }
    if ($migration.Unassessed) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $migration.Unassessed
        return $null
    }
    Add-MtTestResultDetail -Result (
        "All $($Controller.Count) domain controllers have a SYSVOL DFS Replication " +
        "subscription. $($migration.Pass)")
    return $true
}
