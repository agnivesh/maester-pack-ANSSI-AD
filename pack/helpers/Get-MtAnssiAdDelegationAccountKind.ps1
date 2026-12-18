function Get-MtAnssiAdDelegationAccountKind {
    <#
    .SYNOPSIS
    Tells the type of an account with delegation and whether it is enabled.

    .DESCRIPTION
    Type is Computer when objectClass holds computer, otherwise User. Enabled is $null when
    userAccountControl was not read, otherwise whether the disabled flag (0x2) is clear.

    .PARAMETER Row
    A row of Search-MtAnssiAdLdap with objectClass and userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdDelegationAccountKind -Row $row

    Returns Type and Enabled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Row
    )

    $flags = ConvertTo-MtAnssiAdUserAccountControl `
        -Value @($Row.Attribute['userAccountControl'])[0]
    $enabled = $null
    if ($null -ne $flags) { $enabled = ($flags -band 0x2) -eq 0 }
    $type = 'User'
    if (@($Row.Attribute['objectClass']) -contains 'computer') { $type = 'Computer' }
    return [pscustomobject]@{ Type = $type; Enabled = $enabled }
}
