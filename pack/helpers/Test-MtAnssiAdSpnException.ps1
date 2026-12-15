function Test-MtAnssiAdSpnException {
    <#
    .SYNOPSIS
    Evaluates whether a privileged user account with an SPN meets ANSSI's exception.

    .DESCRIPTION
    ANSSI's vuln_spn_priv checkpoint allows a privileged user account to hold an SPN only when
    PSOs are readable, the account has a resultant PSO with minimum length >= 32 and maximum age
    > 0 and < 3 years (1095 days), the account password was changed after the PSO's whenChanged,
    and the account supports only AES (AES128 or AES256, with no DES or RC4). Fails closed ($false)
    when any criterion fails or cannot be verified.

    .PARAMETER Candidate
    The privileged user account entry from Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER AccountRow
    The LDAP row for the candidate with msDS-ResultantPSO and msDS-SupportedEncryptionTypes.

    .PARAMETER PsoByDn
    Hashtable mapping PSO distinguished names to their LDAP rows.

    .PARAMETER PsoReadable
    Whether the identity can read PSOs, from Read-MtAnssiAdSpnExceptionData.

    .EXAMPLE
    Test-MtAnssiAdSpnException -Candidate $c -AccountRow $row -PsoByDn $byDn -PsoReadable $true

    Returns $true if exempted, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Candidate,
        [AllowNull()] [object] $AccountRow,
        [Parameter(Mandatory)] [hashtable] $PsoByDn,
        [Parameter(Mandatory)] [bool] $PsoReadable
    )

    if (-not $PsoReadable -or $null -eq $AccountRow) { return $false }
    if (-not (Test-MtAnssiAdSpnEncryption -AccountRow $AccountRow `
                -UserAccountControl $Candidate.Item.UserAccountControl)) {
        return $false
    }
    $psoDn = [string]@($AccountRow.Attribute['msDS-ResultantPSO'])[0]
    if (-not $psoDn) { return $false }

    $pso = $PsoByDn[$psoDn]
    if (-not (Test-MtAnssiAdSpnPso -PsoRow $pso)) { return $false }

    $pwdLastSet = $Candidate.Item.PasswordLastSet
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $whenChanged = [datetime]::MinValue
    $rawChanged = [string]@($pso.Attribute['whenChanged'])[0] -replace '\..*$'
    if ($null -eq $pwdLastSet -or -not [datetime]::TryParseExact(
            $rawChanged, 'yyyyMMddHHmmss', $invariant, $styles, [ref]$whenChanged)) {
        return $false
    }
    return ($pwdLastSet.ToUniversalTime() -gt $whenChanged)
}
