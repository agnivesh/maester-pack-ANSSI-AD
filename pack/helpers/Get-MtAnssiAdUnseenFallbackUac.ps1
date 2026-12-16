function Get-MtAnssiAdUnseenFallbackUac {
    <#
    .SYNOPSIS
    Checks whether an account was already seen and returns any fallback Computer entry and UAC.

    .PARAMETER Item
    A collected account object.

    .PARAMETER Seen
    A case-insensitive HashSet tracking seen identity keys.

    .PARAMETER ComputerUac
    A hashtable mapping normalized identity keys to Computer account objects.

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
            return [PSCustomObject]@{
                IsDuplicate  = $true
                FallbackUac  = $null
                FallbackItem = $null
            }
        }
    }
    $fallbackItem = $null
    $fallbackUac = $null
    foreach ($key in $keys) {
        $null = $Seen.Add($key)
        $entry = $ComputerUac[$key.ToLowerInvariant()]
        if ($null -eq $fallbackItem -and $null -ne $entry) {
            $fallbackItem = $entry
            $fallbackUac = $entry.UserAccountControl
        }
    }
    return [PSCustomObject]@{
        IsDuplicate  = $false
        FallbackUac  = $fallbackUac
        FallbackItem = $fallbackItem
    }
}
