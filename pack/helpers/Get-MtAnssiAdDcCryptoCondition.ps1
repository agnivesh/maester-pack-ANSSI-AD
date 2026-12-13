function Get-MtAnssiAdDcCryptoCondition {
    <#
    .SYNOPSIS
    Lists the weak Kerberos encryption settings of one domain controller, with their ANSSI grade.

    .DESCRIPTION
    Applies the thresholds of the ANSSI checkpoint vuln_dc_crypto to the
    msDS-SupportedEncryptionTypes value and the userAccountControl of a domain controller:
    - grade 2, 'DES enabled': DES-CBC-CRC (0x1) or DES-CBC-MD5 (0x2) set, or USE_DES_KEY_ONLY
      (0x200000) in userAccountControl;
    - grade 3, 'No AES128 or AES256': neither 0x8 nor 0x10 set (an empty value counts as 0);
    - grade 4, 'RC4 enabled': RC4 (0x4) set.

    Returns the conditions found, each with Grade and Text, and Complete: false when the value is
    not a number or userAccountControl was not read, so that the conditions found may not be
    all of them.

    .PARAMETER Types
    The value of msDS-SupportedEncryptionTypes as text, or $null when not set.

    .PARAMETER AccountControl
    The value of userAccountControl as text, or $null when not read.

    .EXAMPLE
    Get-MtAnssiAdDcCryptoCondition -Types '28' -AccountControl '532480'

    Returns Complete $true and one condition, grade 4 'RC4 enabled'.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [string] $Types,

        [AllowNull()]
        [string] $AccountControl
    )

    $value = 0
    $hasValue = [string]::IsNullOrEmpty($Types) -or [int]::TryParse($Types, [ref]$value)
    $flags = 0
    $hasFlags = [int]::TryParse([string]$AccountControl, [ref]$flags)

    $conditions = [System.Collections.Generic.List[object]]::new()
    if (($value -band 0x3) -ne 0 -or ($flags -band 0x200000) -ne 0) {
        $conditions.Add([pscustomobject]@{ Grade = 2; Text = 'DES enabled' })
    }
    if ($hasValue -and ($value -band 0x18) -eq 0) {
        $conditions.Add([pscustomobject]@{ Grade = 3; Text = 'No AES128 or AES256' })
    }
    if (($value -band 0x4) -ne 0) {
        $conditions.Add([pscustomobject]@{ Grade = 4; Text = 'RC4 enabled' })
    }

    return [pscustomobject]@{
        Condition = $conditions.ToArray()
        Complete  = $hasValue -and $hasFlags
    }
}
