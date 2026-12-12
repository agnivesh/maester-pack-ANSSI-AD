function Get-MtAnssiAdRodcList {
    <#
    .SYNOPSIS
    Returns the read-only domain controllers among the collected computers.

    .DESCRIPTION
    Runs Get-MtAnssiAdDomainController on the Computers and DomainControllers of the state and
    keeps the ReadOnly ones. Returns Rodc, the list, and Reason, the sentence to skip with when
    one of the two collections is missing or empty or no domain controller account is found: a
    domain always has one, so an empty Rodc would not mean that the domain has no RODC.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdRodcList -State $adState

    Returns Reason and Rodc, as Get-MtAnssiAdDomainController returns them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Reason = $null; Rodc = @() }
    $categories = @('Computers', 'DomainControllers')
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name $categories
    if (-not $result.Reason) {
        $result.Reason = Get-MtAnssiAdEmptyDataReason -State $State -Name $categories
    }
    if ($result.Reason) { return $result }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    if ($controllers.Count -eq 0) {
        $result.Reason = 'No domain controller computer account was found in the collected data.'
    }
    $result.Rodc = @($controllers | Where-Object { $_.Type -eq 'ReadOnly' })
    return $result
}
