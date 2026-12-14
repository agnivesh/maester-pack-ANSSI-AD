function Get-MtAnssiAdAccountType {
    <#
    .SYNOPSIS
    Says whether an entry is a user or a computer, also when it hides its class.

    .DESCRIPTION
    Returns Computer or User from objectClass, and Other for an object of another class. When the
    class was not returned, the account type decides: sAMAccountType (0x30000000 user,
    0x30000001 machine, 0x30000002 trust), else the account type flags of userAccountControl.
    The directory keeps the two in step. A trust account is a user, as its class is. Returns
    Unknown when neither was read.

    .PARAMETER Attribute
    The attribute table of a row of Search-MtAnssiAdLdap, read with objectClass, sAMAccountType
    and userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdAccountType -Attribute @{ sAMAccountType = @('805306368') }

    Returns 'User'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Attribute
    )

    $class = @($Attribute['objectClass'] | Where-Object { $_ })
    if ($class -contains 'computer') { return 'Computer' }
    if ($class -contains 'user') { return 'User' }
    if ($class.Count -gt 0) { return 'Other' }

    $byAccountType = @{ '805306368' = 'User'; '805306369' = 'Computer'; '805306370' = 'User' }
    $type = $byAccountType[[string]@($Attribute['sAMAccountType'])[0]]
    if ($type) { return $type }

    $flags = ConvertTo-MtAnssiAdUserAccountControl -Value @($Attribute['userAccountControl'])[0]
    # WORKSTATION_TRUST or SERVER_TRUST; then NORMAL_ACCOUNT or INTERDOMAIN_TRUST.
    if (($flags -band 0x3000) -ne 0) { return 'Computer' }
    if (($flags -band 0xA00) -ne 0) { return 'User' }
    return 'Unknown'
}
