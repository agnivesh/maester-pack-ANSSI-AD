function Get-MtAnssiAdDesKeyOnlyRow {
    <#
    .SYNOPSIS
    Builds a result row for Get-MtAnssiAdDesKeyOnlyAccount with optional Computer fallbacks.

    .PARAMETER Item
    The collected account object, or $null.

    .PARAMETER Type
    The account type: User, Computer, or MSA.

    .PARAMETER FallbackItem
    Optional matching Computer entry used when an MSA lacks reporting fields.

    .PARAMETER Assessed
    Whether USE_DES_KEY_ONLY could be assessed for the account.

    .EXAMPLE
    Get-MtAnssiAdDesKeyOnlyRow -Item $msa -Type 'MSA' -FallbackItem $comp -Assessed $true
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [string] $Type,

        [AllowNull()]
        [object] $FallbackItem,

        [Parameter(Mandatory)]
        [bool] $Assessed
    )

    if ($null -eq $Item) {
        return [PSCustomObject]@{
            Type = $Type; Name = $null; DistinguishedName = $null; Enabled = $null
            PasswordLastSet = $null; LastLogonDate = $null; Assessed = $Assessed
        }
    }
    $enabled = $Item.Enabled
    $pwdLastSet = $Item.PasswordLastSet
    $lastLogon = $Item.LastLogonDate
    if ($Type -eq 'MSA' -and $null -ne $FallbackItem) {
        if ($null -eq $enabled) { $enabled = $FallbackItem.Enabled }
        if ($null -eq $pwdLastSet) { $pwdLastSet = $FallbackItem.PasswordLastSet }
        if ($null -eq $lastLogon) { $lastLogon = $FallbackItem.LastLogonDate }
    }
    return [PSCustomObject]@{
        Type              = $Type
        Name              = $Item.SamAccountName
        DistinguishedName = $Item.DistinguishedName
        Enabled           = $enabled
        PasswordLastSet   = $pwdLastSet
        LastLogonDate     = $lastLogon
        Assessed          = $Assessed
    }
}
