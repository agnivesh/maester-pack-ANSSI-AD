function Get-MtAnssiAdDesKeyOnlyFlag {
    <#
    .SYNOPSIS
    Resolves whether USE_DES_KEY_ONLY (0x200000) is set on a collected account.

    .DESCRIPTION
    Returns $true when USE_DES_KEY_ONLY is set, $false when it is clear, and $null when the flag
    was not returned. User accounts are read from UseDESKeyOnly; computers and service accounts
    are read from UseDESKeyOnly if present, otherwise from userAccountControl (0x200000).

    .PARAMETER Item
    The collected account object, or $null.

    .PARAMETER Type
    The account type: User, Computer, or MSA.

    .PARAMETER FallbackUac
    Optional fallback UserAccountControl value from a matching Computer entry.

    .EXAMPLE
    Get-MtAnssiAdDesKeyOnlyFlag -Item $user -Type 'User'
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [string] $Type,

        [AllowNull()]
        [object] $FallbackUac
    )

    if ($null -eq $Item) { return $null }
    if ($Type -eq 'User') { return $Item.UseDESKeyOnly }
    if ($null -ne $Item.PSObject.Properties['UseDESKeyOnly'] -and
        $null -ne $Item.UseDESKeyOnly) {
        return [bool]$Item.UseDESKeyOnly
    }
    $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $Item.UserAccountControl
    if ($null -eq $uac) {
        $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $FallbackUac
    }
    if ($null -eq $uac) { return $null }
    return ($uac -band 0x200000) -ne 0
}
