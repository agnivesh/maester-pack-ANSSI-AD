function Get-MtAnssiAdSsoEncryptionFinding {
    <#
    .SYNOPSIS
    Judges the Kerberos encryption types of the account of Entra seamless single sign-on.

    .DESCRIPTION
    Microsoft recommends AES for the account instead of RC4. A msDS-SupportedEncryptionTypes that
    is set and has no AES bit (0x8, 0x10) is a finding, whether it has the RC4 bit (0x4), only
    DES or only feature bits. RC4 next to AES is a note. A value
    that is not set is a note too: the directory does not show which type the domain controllers
    use then, and Microsoft says the default changes from RC4 to AES-256 with the July 2026
    Windows Server update. A value that is not a number is not assessed. Returns Finding,
    Note and Unassessed, lists of sentences.

    .PARAMETER Attribute
    The attribute table of a row of Read-MtAnssiAdSsoAccount.

    .EXAMPLE
    Get-MtAnssiAdSsoEncryptionFinding -Attribute $row.Attribute
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Attribute
    )

    $result = [pscustomobject]@{ Finding = @(); Note = @(); Unassessed = @() }
    $text = [string]@($Attribute['msDS-SupportedEncryptionTypes'])[0]
    if (-not $text -or $text -eq '0') {
        $result.Note = @('msDS-SupportedEncryptionTypes is not set: the directory does not ' +
            'show which Kerberos type is used, and Microsoft says the default changes from ' +
            'RC4 to AES-256 with the July 2026 Windows Server update')
        return $result
    }
    $types = 0
    if (-not [int]::TryParse($text, [ref]$types)) {
        $result.Unassessed = @('msDS-SupportedEncryptionTypes is not a number')
        return $result
    }
    $rc4 = ($types -band 0x4) -ne 0
    $aes = ($types -band 0x18) -ne 0
    if (-not $aes) {
        $allows = if ($rc4) { 'RC4 and ' } else { '' }
        $result.Finding = @("Kerberos allows $($allows)no AES type " +
            "(msDS-SupportedEncryptionTypes $types)")
    } elseif ($rc4) {
        $result.Note = @("RC4 is still allowed next to AES (msDS-SupportedEncryptionTypes $types)")
    }
    return $result
}
