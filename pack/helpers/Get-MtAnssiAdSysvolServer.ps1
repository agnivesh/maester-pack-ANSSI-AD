function Get-MtAnssiAdSysvolServer {
    <#
    .SYNOPSIS
    Lists the server names under which a SYSVOL or NETLOGON share belongs to the forest.

    .DESCRIPTION
    The SYSVOL and NETLOGON shares are served by the domain controllers, and reached through the
    DNS name of a domain (\\contoso.com\SYSVOL), its NetBIOS name, or the name of a domain
    controller. A share of that name on any other server is an ordinary file share.

    Returns the DNS name of the domain and of the forest root domain, the NetBIOS name of the
    domain, and the DNS host name and short name of every domain controller of the forest (the
    configuration partition lists them all). A short name missing from the data is taken from
    the first label of the host name. Empty names are left out.

    .PARAMETER Domain
    The Domain property of the state returned by Get-MtADDomainState.

    .PARAMETER DomainController
    The DomainControllers property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdSysvolServer -Domain $adState.Domain -DomainController $adState.DomainControllers

    Returns, for example, contoso.com, CONTOSO, dc1.contoso.com and DC1.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [object] $Domain,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    $names = @([string]$Domain.DnsRoot, [string]$Domain.Forest, [string]$Domain.NetBIOSName)
    foreach ($controller in $DomainController) {
        $hostName = [string]$controller.DnsHostName
        $shortName = [string]$controller.Name
        if (-not $shortName) { $shortName = ($hostName -split '\.')[0] }
        $names += $hostName, $shortName
    }
    return [string[]]@($names | Where-Object { $_ })
}
