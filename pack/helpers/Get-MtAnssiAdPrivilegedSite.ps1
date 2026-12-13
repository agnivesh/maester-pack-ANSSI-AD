function Get-MtAnssiAdPrivilegedSite {
    <#
    .SYNOPSIS
    Lists the sites that hold a domain controller of the domain.

    .DESCRIPTION
    Domain controllers are members of the privileged group Domain Controllers, and a GPO linked
    to their site applies to them. The site is read from the distinguished name of the entry of
    each domain controller in the Configuration partition (CN=NTDS Settings,CN=<server>,
    CN=Servers,CN=<site>,CN=Sites,...). The site of the workstation of an administrator depends
    on its address, so it is not known. Returns the distinguished names, each once.

    .PARAMETER DomainController
    The domain controllers of the forest, as collected for the DomainControllers category.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedSite -DomainController $adState.DomainControllers -DomainDn 'DC=x'

    Returns, for example, CN=Paris,CN=Sites,CN=Configuration,DC=x.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $DomainController) {
        $isHere = Test-MtAnssiAdDnInDomain -DomainDn $DomainDn `
            -DistinguishedName ([string]$entry.ServerReference)
        $site = [regex]::Match([string]$entry.DistinguishedName,
            '(?<=[^\\](?:\\\\)*),CN=Servers,(CN=.+,CN=Sites,CN=Configuration,.+)$', 'IgnoreCase')
        if ($isHere -and $site.Success -and $seen.Add($site.Groups[1].Value)) {
            $site.Groups[1].Value
        }
    }
}
