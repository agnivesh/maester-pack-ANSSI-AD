function Get-MtAnssiAdRodcList {
    <#
    .SYNOPSIS
    Returns the read-only domain controllers among the collected computers.

    .DESCRIPTION
    Runs Get-MtAnssiAdDomainController on the Computers and DomainControllers of the state and
    keeps the ReadOnly ones. Returns nothing when the state, or one of the two collections, is
    missing: the caller then skips on the reason of Get-MtAnssiAdPrivilegedAccount or of
    Get-MtAnssiAdEmptyDataReason.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdRodcList -State $adState

    Returns the RODCs, as Get-MtAnssiAdDomainController returns them.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    if ($null -eq $State -or $null -eq $State.Computers -or $null -eq $State.DomainControllers) {
        return @()
    }
    return @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers | Where-Object { $_.Type -eq 'ReadOnly' })
}
