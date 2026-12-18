function Get-MtAnssiAdPrivilegedDelegation {
    <#
    .SYNOPSIS
    Finds the accounts allowed to delegate to a domain controller, to the krbtgt service or to a
    service of a privileged account.

    .DESCRIPTION
    Constrained delegation lets an account request service tickets on behalf of a user to the
    services named in its msDS-AllowedToDelegateTo attribute. Returns one object for each account
    of the rows that names a privileged service there: a service on a domain controller (the host
    part of the service principal name is the DNS name or the short name of a domain controller,
    or the whole name is a service principal name of a domain controller account, compared
    without regard to case; or the host part is that of a domain controller of another domain,
    ForeignHost), the krbtgt service, or a service of one of the privileged accounts
    given (Get-MtAnssiAdPrivilegedAccountName). Disabled accounts are returned too.

    Each result has Name, DistinguishedName, Type (Computer when objectClass holds computer,
    otherwise User), Enabled and ProtocolTransition (TRUSTED_TO_AUTH_FOR_DELEGATION, 0x1000000)
    from userAccountControl, both $null when it was not read, Target, the privileged services, and
    TargetLabel, a hashtable from each target on a domain controller without a computer account in
    this domain to what it is.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName, objectClass,
    userAccountControl and msDS-AllowedToDelegateTo.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount; none by default.

    .PARAMETER ForeignHost
    The host names of the domain controllers that have no computer account in this domain, as
    Host of Get-MtAnssiAdForeignController; none by default.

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
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount,

        [hashtable] $ForeignHost = @{}
    )

    $names = Get-MtAnssiAdControllerName -Controller $Controller
    $label = Add-MtAnssiAdForeignHost -Names $names -ForeignHost $ForeignHost
    $other = Get-MtAnssiAdPrivilegedAccountName -Account $PrivilegedAccount
    foreach ($key in $other.Host.Keys) { $names.Host[$key] = $true }
    foreach ($key in $other.Spn.Keys) { $names.Spn[$key] = $true }

    foreach ($item in $Row) {
        $targets = @(Select-MtAnssiAdPrivilegedSpn -ControllerHost $names.Host `
                -ControllerSpn $names.Spn `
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
            TargetLabel        = Get-MtAnssiAdTargetLabel -Target $targets -Label $label
        }
        if (@($item.Attribute['objectClass']) -contains 'computer') { $found.Type = 'Computer' }
        if ($null -ne $flags) {
            $found.Enabled = ($flags -band 0x2) -eq 0
            $found.ProtocolTransition = ($flags -band 0x1000000) -ne 0
        }
        $found
    }
}
