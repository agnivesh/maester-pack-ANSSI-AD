function Select-MtAnssiAdPrivilegedSpn {
    <#
    .SYNOPSIS
    Keeps the service principal names that point to a domain controller or to krbtgt.

    .DESCRIPTION
    A service principal name has the form class/host[:port][/name]. A name is kept when its class
    is krbtgt, when its host is one of the domain controller host names given, or when the whole
    name is one of the service principal names of a domain controller account. The last rule
    catches the names that use the GUID of the directory service object of a domain controller,
    such as ldap/<guid>._msdcs.<forest> or the replication service
    E3514235-4B06-11D1-AB04-00C04FC2DCD2/<guid>/<domain>. The comparisons ignore case, because
    the lookups are hashtables. A name without a host part matches no host.

    .PARAMETER ServicePrincipalName
    The service principal names to check.

    .PARAMETER ControllerHost
    A hashtable whose keys are the DNS names and short names of the domain controllers.

    .PARAMETER ControllerSpn
    A hashtable whose keys are the service principal names of the domain controller accounts.

    .EXAMPLE
    Select-MtAnssiAdPrivilegedSpn -ServicePrincipalName $spns -ControllerHost $hosts `
        -ControllerSpn $controllerSpns

    Returns the names that target a domain controller or the krbtgt service.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [string[]] $ServicePrincipalName,

        [Parameter(Mandatory)]
        [hashtable] $ControllerHost,

        [Parameter(Mandatory)]
        [hashtable] $ControllerSpn
    )

    foreach ($spn in $ServicePrincipalName) {
        $parts = ([string]$spn) -split '/'
        $hostName = Get-MtAnssiAdSpnHost -ServicePrincipalName $spn
        $isController = $ControllerHost.ContainsKey($hostName) -or
        $ControllerSpn.ContainsKey([string]$spn)
        if ($parts[0] -eq 'krbtgt' -or $isController) {
            $spn
        }
    }
}
