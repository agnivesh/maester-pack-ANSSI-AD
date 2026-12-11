function Get-MtAnssiAdPrivilegedDelegation {
    <#
    .SYNOPSIS
    Finds the accounts allowed to delegate to a domain controller or to the krbtgt service.

    .DESCRIPTION
    Constrained delegation lets an account request service tickets on behalf of a user to the
    services named in its msDS-AllowedToDelegateTo attribute. Returns one object for each account
    of the rows that names a privileged service there: a service on a domain controller (the host
    part of the service principal name is the DNS name or the short name of a domain controller,
    compared without regard to case), or the krbtgt service. Disabled accounts are returned too.

    Each result has Name, DistinguishedName, Type (Computer when objectClass holds computer,
    otherwise User), Enabled and ProtocolTransition (TRUSTED_TO_AUTH_FOR_DELEGATION, 0x1000000)
    from userAccountControl, both $null when it was not read, and Target, the privileged services.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName, objectClass,
    userAccountControl and msDS-AllowedToDelegateTo.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedDelegation -Row $rows -Controller $controllers

    Returns the accounts with their privileged delegation targets.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $controllerHost = @{}
    foreach ($item in $Controller) {
        foreach ($name in @($item.Computer.DnsHostName, $item.Computer.Name)) {
            if ($name) { $controllerHost[[string]$name] = $true }
        }
    }

    foreach ($item in $Row) {
        $targets = @(Select-MtAnssiAdPrivilegedSpn -ControllerHost $controllerHost `
                -ServicePrincipalName $item.Attribute['msDS-AllowedToDelegateTo'])
        if ($targets.Count -eq 0) { continue }

        $uac = @($item.Attribute['userAccountControl'])[0]
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $uac
        $found = [pscustomobject]@{
            Name               = [string]@($item.Attribute['sAMAccountName'])[0]
            DistinguishedName  = $item.DistinguishedName
            Type               = 'User'
            Enabled            = $null
            ProtocolTransition = $null
            Target             = $targets
        }
        if (@($item.Attribute['objectClass']) -contains 'computer') { $found.Type = 'Computer' }
        if ($null -ne $flags) {
            $found.Enabled = ($flags -band 0x2) -eq 0
            $found.ProtocolTransition = ($flags -band 0x1000000) -ne 0
        }
        $found
    }
}
