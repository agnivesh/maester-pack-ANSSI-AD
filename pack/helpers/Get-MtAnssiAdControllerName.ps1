function Get-MtAnssiAdControllerName {
    <#
    .SYNOPSIS
    Collects the names by which a delegation target can name a domain controller.

    .DESCRIPTION
    Returns Host, a hashtable whose keys are the DNS names and short names of the domain
    controllers and the host part of every service principal name of their computer accounts,
    and Spn, a hashtable whose keys are those service principal names. The host parts catch the
    alternate names of a domain controller (netdom computername /add registers them as HOST/
    names only): the KDC maps cifs/, ldap/, http/ and the other service classes of
    sPNMappings to HOST/, so a delegation to any service on such a name reaches the domain
    controller. Hashtable keys ignore case, as the directory does. Empty values are left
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
            if (-not $name) { continue }
            $spn[[string]$name] = $true
            $spnHost = Get-MtAnssiAdSpnHost -ServicePrincipalName $name
            if ($spnHost) { $hostName[$spnHost] = $true }
        }
    }
    return [pscustomobject]@{ Host = $hostName; Spn = $spn }
}
