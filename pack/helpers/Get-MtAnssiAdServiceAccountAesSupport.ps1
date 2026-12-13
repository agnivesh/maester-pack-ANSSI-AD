function Get-MtAnssiAdServiceAccountAesSupport {
    <#
    .SYNOPSIS
    Tells for each user account with a service principal name whether it declares AES.

    .DESCRIPTION
    Takes the rows of the pack's search for user accounts with a servicePrincipalName and
    returns one object per account with Name, DistinguishedName, Enabled (from
    userAccountControl; $null when it was not read, is 0 or negative, as
    ConvertTo-MtAnssiAdUserAccountControl rules), ServicePrincipalName (all names), Types (the
    value of msDS-SupportedEncryptionTypes) and SupportsAes: $true when AES128 (0x8) or AES256
    (0x10) is set, $false when neither is set or the attribute is not set, $null when the value
    is not a number.

    The krbtgt account of the domain and those of the read-only domain controllers are left out:
    they are the accounts of the key distribution center, not service accounts. An account is
    that of a read-only domain controller when its name is krbtgt_ followed by a number and
    msDS-SecondaryKrbTgtNumber, which only the system can write, has a value. Any other account
    whose name starts with krbtgt_ is judged, also when that attribute could not be read.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName, servicePrincipalName,
    msDS-SupportedEncryptionTypes, userAccountControl and msDS-SecondaryKrbTgtNumber.

    .EXAMPLE
    Get-MtAnssiAdServiceAccountAesSupport -Row $rows

    Returns one object per service account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Row
    )

    foreach ($item in $Row) {
        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        $number = @($item.Attribute['msDS-SecondaryKrbTgtNumber'])[0]
        $isRodcKrbtgt = $number -and $name -match '^krbtgt_[0-9]+\z'
        if ($name -eq 'krbtgt' -or $isRodcKrbtgt) { continue }

        $types = @($item.Attribute['msDS-SupportedEncryptionTypes'])[0]
        $value = 0
        $supportsAes = $null
        if ([string]::IsNullOrEmpty($types) -or [int]::TryParse($types, [ref]$value)) {
            $supportsAes = ($value -band 0x18) -ne 0
        }
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $enabled = $null
        if ($null -ne $flags) { $enabled = ($flags -band 0x2) -eq 0 }

        [pscustomobject]@{
            Name                 = $name
            DistinguishedName    = $item.DistinguishedName
            Enabled              = $enabled
            ServicePrincipalName = @($item.Attribute['servicePrincipalName'])
            Types                = $types
            SupportsAes          = $supportsAes
        }
    }
}
