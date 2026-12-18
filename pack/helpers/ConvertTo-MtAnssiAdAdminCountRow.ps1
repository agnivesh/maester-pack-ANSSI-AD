function ConvertTo-MtAnssiAdAdminCountRow {
    <#
    .SYNOPSIS
    Turns one row of the pack's adminCount search into an account with typed values.

    .DESCRIPTION
    Reads adminCount, userAccountControl, sAMAccountName and objectClass from the Attribute table
    of a row of Search-MtAnssiAdLdap. AdminCount is 0 or 1, and $null when it is missing or has
    another value. Enabled is $null when userAccountControl was not read
    (ConvertTo-MtAnssiAdUserAccountControl). Type is Computer when objectClass holds computer,
    User otherwise.

    .PARAMETER Row
    A row with DistinguishedName and Attribute.

    .EXAMPLE
    ConvertTo-MtAnssiAdAdminCountRow -Row $row

    Returns Name, Type, Enabled, AdminCount and DistinguishedName.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row
    )

    $count = 0
    $text = [string]@($Row.Attribute['adminCount'])[0]
    $adminCount = $null
    if ([int]::TryParse($text, [ref]$count) -and $count -in 0, 1) { $adminCount = $count }
    $uac = ConvertTo-MtAnssiAdUserAccountControl `
        -Value @($Row.Attribute['userAccountControl'])[0]
    $enabled = $null
    if ($null -ne $uac) { $enabled = ($uac -band 2) -eq 0 }
    $type = 'User'
    if (@($Row.Attribute['objectClass']) -contains 'computer') { $type = 'Computer' }
    return [pscustomobject]@{
        Name              = [string]@($Row.Attribute['sAMAccountName'])[0]
        Type              = $type
        Enabled           = $enabled
        AdminCount        = $adminCount
        DistinguishedName = [string]$Row.DistinguishedName
    }
}
