function Test-MtAnssiAdSpnEncryption {
    <#
    .SYNOPSIS
    Checks whether an account supports only AES for Kerberos encryption.

    .DESCRIPTION
    Returns $true when msDS-SupportedEncryptionTypes is a valid integer with AES128 (0x8) or
    AES256 (0x10) enabled, no DES or RC4 bits (0x7) enabled, and UserAccountControl does not have
    USE_DES_KEY_ONLY (0x200000), DONT_EXPIRE_PASSWORD (0x10000), or SMARTCARD_REQUIRED (0x40000)
    set. Fails closed ($false) when
    msDS-SupportedEncryptionTypes is missing or not a number, or when UserAccountControl cannot be
    read (0 or $null).

    .PARAMETER AccountRow
    The LDAP row of the account with msDS-SupportedEncryptionTypes.

    .PARAMETER UserAccountControl
    The UserAccountControl value of the account, or $null.

    .EXAMPLE
    Test-MtAnssiAdSpnEncryption -AccountRow $row -UserAccountControl 512

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $AccountRow,
        [AllowNull()] [object] $UserAccountControl
    )

    if ($null -eq $AccountRow) { return $false }
    $raw = [string]@($AccountRow.Attribute['msDS-SupportedEncryptionTypes'])[0]
    $types = 0
    if (-not [int]::TryParse($raw, [ref]$types)) { return $false }
    if (($types -band 0x18) -eq 0 -or ($types -band 0x7) -ne 0) { return $false }

    $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $UserAccountControl
    if ($null -eq $uac -or ($uac -band 0x250000) -ne 0) { return $false }
    return $true
}
