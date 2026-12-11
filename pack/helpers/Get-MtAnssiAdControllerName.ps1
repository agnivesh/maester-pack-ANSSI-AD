function Get-MtAnssiAdControllerName {
    <#
    .SYNOPSIS
    Collects the names by which a delegation target can name a domain controller.

    .DESCRIPTION
    Returns Host, a hashtable whose keys are the DNS names and short names of the domain
    controllers, and Spn, a hashtable whose keys are the service principal names of their
    computer accounts. Hashtable keys ignore case, as the directory does. Empty values are left
    out.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    $names = Get-MtAnssiAdControllerName -Controller $controllers

    Returns the two lookups for Select-MtAnssiAdPrivilegedSpn.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $hostName = @{}
    $spn = @{}
    foreach ($item in $Controller) {
        foreach ($name in @($item.Computer.DnsHostName, $item.Computer.Name)) {
            if ($name) { $hostName[[string]$name] = $true }
        }
        foreach ($name in $item.Computer.ServicePrincipalName) {
            if ($name) { $spn[[string]$name] = $true }
        }
    }
    return [pscustomobject]@{ Host = $hostName; Spn = $spn }
}
