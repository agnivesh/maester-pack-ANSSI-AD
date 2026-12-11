function Add-MtAnssiAdRevealedValue {
    <#
    .SYNOPSIS
    Files the accounts of msDS-RevealedUsers values under the RODC that cached them.

    .DESCRIPTION
    Each value is a DN-with-binary string (B:<length>:<hex>:<distinguished name>). Adds the
    RODC name to the set of the account's distinguished name in Table. The
    values are read in a plain loop: an RODC can hold many.

    .PARAMETER Table
    A hashtable (keys ignore case) from the distinguished name of an account to a set of RODC names.

    .PARAMETER Value
    The values of msDS-RevealedUsers of one RODC.

    .PARAMETER Rodc
    The name of that RODC.

    .EXAMPLE
    Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values -Rodc 'RO1'

    Changes the table; returns nothing.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Value,
        [Parameter(Mandatory)] [string] $Rodc
    )

    foreach ($item in $Value) {
        if (-not $item) { continue }
        $dn = [string]$item -replace '^B:\d+:[0-9A-Fa-f]*:', ''
        if (-not $Table.ContainsKey($dn)) {
            $Table[$dn] = [System.Collections.Generic.SortedSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        $null = $Table[$dn].Add($Rodc)
    }
}
