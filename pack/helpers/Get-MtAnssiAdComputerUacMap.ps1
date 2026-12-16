function Get-MtAnssiAdComputerUacMap {
    <#
    .SYNOPSIS
    Indexes computer accounts by normalized distinguishedName and objectSid keys.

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
        if ($null -eq $comp) { continue }
        foreach ($key in @(Get-MtAnssiAdAccountIdentityKey -Item $comp)) {
            $map[$key.ToLowerInvariant()] = $comp
        }
    }
    return $map
}
