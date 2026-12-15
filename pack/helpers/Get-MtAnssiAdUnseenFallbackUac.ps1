function Get-MtAnssiAdUnseenFallbackUac {
    <#
    .SYNOPSIS
    Checks whether an account was already seen and returns any fallback UserAccountControl value.

    .PARAMETER Item
    A collected account object.

    .PARAMETER Seen
    A case-insensitive HashSet tracking seen identity keys.

    .PARAMETER ComputerUac
    A hashtable mapping normalized identity keys to UserAccountControl values.

    .EXAMPLE
    Get-MtAnssiAdUnseenFallbackUac -Item $msa -Seen $seen -ComputerUac $computerUac
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $Seen,

        [Parameter(Mandatory)]
        [hashtable] $ComputerUac
    )

    $keys = @(Get-MtAnssiAdAccountIdentityKey -Item $Item)
    foreach ($key in $keys) {
        if ($Seen.Contains($key)) {
            return [PSCustomObject]@{ IsDuplicate = $true; FallbackUac = $null }
        }
    }
    $fallback = $null
    foreach ($key in $keys) {
        $null = $Seen.Add($key)
        if ($null -eq $fallback) { $fallback = $ComputerUac[$key.ToLowerInvariant()] }
    }
    return [PSCustomObject]@{ IsDuplicate = $false; FallbackUac = $fallback }
}
