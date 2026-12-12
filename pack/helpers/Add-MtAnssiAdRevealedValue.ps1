function Add-MtAnssiAdRevealedValue {
    <#
    .SYNOPSIS
    Files the accounts of msDS-RevealedList values under the RODC that cached them.

    .DESCRIPTION
    Each value is a DN-with-string (S:<length>:<secret attribute>:<distinguished name>, MS-ADTS
    3.1.1.2.2.2.1). Adds the RODC name to the set of the account's distinguished name in Table.
    Returns whether the RODC could be assessed: it has at least one value, and every value has
    that form. The values are read in a plain loop: an RODC can hold many.

    .PARAMETER Table
    A hashtable (keys ignore case) from the distinguished name of an account to a set of RODC names.

    .PARAMETER Value
    The values of msDS-RevealedList of one RODC.

    .PARAMETER Rodc
    The name of that RODC.

    .EXAMPLE
    Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values -Rodc 'RO1'

    Changes the table; returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable] $Table,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Value,
        [Parameter(Mandatory)] [string] $Rodc
    )

    $found = $false
    $valid = $true
    foreach ($item in $Value) {
        if ([string]$item -notmatch '^S:\d+:[^:]*:(?<dn>.+)$') {
            $valid = $false
            continue
        }
        $found = $true
        $dn = $Matches['dn']
        if (-not $Table.ContainsKey($dn)) {
            $Table[$dn] = [System.Collections.Generic.SortedSet[string]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        $null = $Table[$dn].Add($Rodc)
    }
    return $found -and $valid
}
