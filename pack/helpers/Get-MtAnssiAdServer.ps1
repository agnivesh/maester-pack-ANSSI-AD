function Get-MtAnssiAdServer {
    <#
    .SYNOPSIS
    Finds the server and cluster computer accounts of the domain.

    .DESCRIPTION
    A computer account is a cluster account when one of its service principal names starts with
    MSClusterVirtualServer/: the cluster name account and the accounts of clustered services or
    applications carry it. A computer account that is neither a cluster account nor a domain
    controller is a server when its operating system name contains Server.

    A computer account that is neither and has no operating system name may be a server whose
    operatingSystem the identity cannot read, or a computer that has none. It is in NoSystem.
    ControllerSystem says whether at least one domain controller shows its operating system, in
    its computer account or in its domain controller entry: if none does, the identity probably
    cannot read the attribute at all.

    Disabled accounts are returned too, the callers decide what to do with them. The computer
    accounts are read in one plain loop: directories can hold hundreds of thousands of computers.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdServer -Computer $computers -DomainController $entries

    Returns the server accounts in Server, the cluster accounts in Cluster, the accounts without
    an operating system in NoSystem, and ControllerSystem.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # The controllers hold the very account objects of $Computer: compare the objects, so an
    # account without a distinguished name never matches another one.
    $controllerAccounts = [System.Collections.Generic.HashSet[object]]::new(
        [System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    $controllers = @(Get-MtAnssiAdDomainController -Computer $Computer `
            -DomainController $DomainController)
    foreach ($controller in $controllers) {
        $null = $controllerAccounts.Add($controller.Computer)
    }

    $servers = [System.Collections.Generic.List[object]]::new()
    $clusters = [System.Collections.Generic.List[object]]::new()
    $noSystem = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        if (@(@($item.ServicePrincipalName) -like 'MSClusterVirtualServer/*').Count -gt 0) {
            $clusters.Add($item)
        } elseif ($controllerAccounts.Contains($item)) {
            continue
        } elseif ([string]$item.OperatingSystem -like '*Server*') {
            $servers.Add($item)
        } elseif ($null -ne $item -and [string]::IsNullOrWhiteSpace($item.OperatingSystem)) {
            $noSystem.Add($item)
        }
    }

    $controllerSystem = @(@($controllers.Computer) + $DomainController |
            Where-Object { $_.OperatingSystem -match '\S' })
    Write-Verbose "Servers: $($servers.Count), cluster accounts: $($clusters.Count)"
    return [PSCustomObject]@{
        Server           = $servers.ToArray()
        Cluster          = $clusters.ToArray()
        NoSystem         = $noSystem.ToArray()
        ControllerSystem = $controllerSystem.Count -gt 0
    }
}
