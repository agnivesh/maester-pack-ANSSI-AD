function Get-MtAnssiAdComputerUacMap {
    <#
    .SYNOPSIS
    Indexes computer UserAccountControl values by normalized distinguishedName and objectSid keys.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdComputerUacMap -Computer $adState.Computers
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $map = @{}
    foreach ($comp in $Computer) {
        if ($null -eq $comp -or $null -eq $comp.UserAccountControl) { continue }
        foreach ($key in @(Get-MtAnssiAdAccountIdentityKey -Item $comp)) {
            $map[$key.ToLowerInvariant()] = $comp.UserAccountControl
        }
    }
    return $map
}
