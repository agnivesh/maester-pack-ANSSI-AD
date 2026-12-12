function Get-MtAnssiAdDelegationTargetType {
    <#
    .SYNOPSIS
    Builds a lookup from the distinguished name of each privileged account to what it is.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case as the directory does, from distinguished name to
    'Writable domain controller', 'Read-only domain controller' or, for another privileged
    account, its kind and the privileged groups that reach it. A domain controller is named as
    such even when it is also a privileged account through Domain Controllers.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER PrivilegedAccount
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdDelegationTargetType -Controller $controllers -PrivilegedAccount $accounts

    Returns the lookup.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $PrivilegedAccount
    )

    $typeByDn = @{}
    foreach ($item in $PrivilegedAccount) {
        $typeByDn[[string]$item.DistinguishedName] =
        "$($item.Kind) privileged through $($item.Group -join ', ')"
    }
    foreach ($item in $Controller) {
        $typeByDn[[string]$item.DistinguishedName] = if ($item.Type -eq 'ReadOnly') {
            'Read-only domain controller'
        } else { 'Writable domain controller' }
    }
    return $typeByDn
}
