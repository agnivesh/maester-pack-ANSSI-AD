function Select-MtAnssiAdUnmanagedComputer {
    <#
    .SYNOPSIS
    Leaves the managed service accounts out of the computers that may be servers.

    .DESCRIPTION
    A standalone managed service account is a computer by class and has no operating system, so
    it looks like a server that hides its own. Maester does not return the class of computers,
    so this runs the pack's own search for managed service accounts
    (Read-MtAnssiAdManagedServiceAccount) once, and returns the computers that it did not find.
    When the search fails the computers are returned unchanged, and Note says so with the reason.

    .PARAMETER Stale
    The computers, as in Stale of Get-MtAnssiAdStaleComputer, with Computer and Date.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Select-MtAnssiAdUnmanagedComputer -Stale $possible -State $adState

    Returns Stale, the computers that are no managed service account, and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Stale,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Stale = $Stale; Note = '' }
    if ($Stale.Count -eq 0) { return $result }
    $read = Read-MtAnssiAdManagedServiceAccount -State $State
    if ($read.Reason) {
        $result.Note = " The pack's own search for standalone managed service accounts failed, " +
        "so they are listed with these computers. $($read.Reason)"
        return $result
    }
    $managed = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($read.Account.DistinguishedName | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $result.Stale = @($Stale | Where-Object {
            -not $managed.Contains([string]$_.Computer.DistinguishedName) })
    return $result
}
