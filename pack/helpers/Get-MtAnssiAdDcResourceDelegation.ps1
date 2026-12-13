function Get-MtAnssiAdDcResourceDelegation {
    <#
    .SYNOPSIS
    Finds the domain controllers, krbtgt accounts and other privileged accounts on which
    resource-based constrained delegation is configured.

    .DESCRIPTION
    Resource-based constrained delegation is configured on the target account, in its
    msDS-AllowedToActOnBehalfOfOtherIdentity attribute, a security descriptor that lists the
    accounts allowed to delegate to it. Returns one object for each row whose distinguished name
    is that of a domain controller (compared without regard to case), or whose sAMAccountName is
    krbtgt or krbtgt_ followed by a number (the krbtgt account of a read-only domain controller,
    as Windows names it), whatever the descriptor allows. The descriptor is not parsed:
    each result gives its size in bytes. A row that is no domain controller and whose
    sAMAccountName was not read could be a krbtgt account: it is returned with Type $null.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName and, as bytes,
    msDS-AllowedToActOnBehalfOfOtherIdentity.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount. A row with the
    distinguished name of one is returned too; its Type names the privileged groups.

    .EXAMPLE
    Get-MtAnssiAdDcResourceDelegation -Row $rows -Controller $controllers

    Returns Name, DistinguishedName, Type and Size for each privileged target, and for each
    object that could not be assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount
    )

    $typeByDn = Get-MtAnssiAdDelegationTargetType -Controller $Controller `
        -PrivilegedAccount $PrivilegedAccount

    foreach ($item in $Row) {
        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        $type = $typeByDn[[string]$item.DistinguishedName]
        if (-not $type -and $name -match '^krbtgt(_[0-9]+)?\z') {
            $type = 'krbtgt account'
        }
        if (-not $type -and $name) { continue }

        [pscustomobject]@{
            Name              = $name
            DistinguishedName = $item.DistinguishedName
            Type              = $type
            Size              = @($item.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity'] |
                    ForEach-Object { $_.Length } | Measure-Object -Sum).Sum
        }
    }
}
