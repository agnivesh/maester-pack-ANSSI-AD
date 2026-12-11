function Get-MtAnssiAdRodcStateReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a check of the RODC password replication lists, or nothing.

    .DESCRIPTION
    The checks of the never-reveal and reveal lists of read-only domain controllers need the
    domain, with its SID, and collections that every domain holds: computers (those of the
    domain controllers), groups and domain controller entries. Returns the reason of
    Get-MtAnssiAdEmptyDataReason or Get-MtAnssiAdMissingDataReason when one is missing or empty,
    a reason when the SID of the domain was not read, and $null otherwise.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Name
    The collections that must hold objects, for example Computers, Groups, DomainControllers.

    .EXAMPLE
    Get-MtAnssiAdRodcStateReason -State $adState -Name 'Computers', 'Groups', 'DomainControllers'

    Returns $null when the check can run.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string[]] $Name
    )

    $reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'Domain'
    if (-not $reason) { $reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $Name }
    if ($reason) { return $reason }

    $domainSid = [string]$State.Domain.DomainSID.Value
    if ($domainSid -notmatch '^S-1-5-21-\d+-\d+-\d+$') {
        return 'The SID of the domain was not read, so the groups of the domain cannot be named.'
    }
    return $null
}
