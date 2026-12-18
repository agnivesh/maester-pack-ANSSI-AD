function Get-MtAnssiAdSpnHost {
    <#
    .SYNOPSIS
    Returns the host part of a service principal name.

    .DESCRIPTION
    A service principal name has the form class/host[:port][/name]. Returns the host: the text
    between the first slash and the next colon or slash, without a trailing dot, so that
    cifs/dc1.contoso.com. and cifs/dc1.contoso.com give the same host. Returns an empty string
    when the name has no host part.

    .PARAMETER ServicePrincipalName
    The service principal name, for example ldap/dc1.contoso.com:389/contoso.com.

    .EXAMPLE
    Get-MtAnssiAdSpnHost -ServicePrincipalName 'ldap/dc1.contoso.com:389'

    Returns 'dc1.contoso.com'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $ServicePrincipalName
    )

    $parts = $ServicePrincipalName -split '/'
    if ($parts.Count -lt 2) { return '' }
    return (($parts[1] -split ':')[0]).TrimEnd('.')
}

function Read-MtAnssiAdSpnExceptionData {
    <#
    .SYNOPSIS
    Reads the resultant PSO, encryption types, and PSOs for privileged users with SPNs.

    .DESCRIPTION
    Only queries LDAP when Candidate is non-empty. Reads msDS-ResultantPSO,
    msDS-SupportedEncryptionTypes, userAccountControl and pwdLastSet on the candidate accounts
    in one search, so the exception is judged on one consistent read rather than mixing the
    fresh encryption types with the userAccountControl and password date Maester cached
    earlier, and reads the PSOs and their container to verify PSO readability
    (Test-MtAnssiAdPsoReadable). Fails closed on any LDAP
    error or unreadable PSOs, returning a Note explaining why the exception could not be verified.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Candidate
    The privileged user accounts that have at least one service principal name.

    .EXAMPLE
    Read-MtAnssiAdSpnExceptionData -State $adState -Candidate $candidates

    Returns AccountRow, PsoRow, PsoReadable, and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Candidate
    )

    $result = [pscustomobject]@{
        AccountRow  = @()
        PsoRow      = @()
        PsoReadable = $false
        Note        = $null
    }
    if ($Candidate.Count -eq 0) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    $dns = @($Candidate | ForEach-Object { [string]$_.Item.DistinguishedName })
    $psoFilter = '(|(objectClass=msDS-PasswordSettingsContainer)' +
    '(objectClass=msDS-PasswordSettings))'
    $psoAttrs = @(
        'objectClass', 'whenCreated', 'whenChanged',
        'msDS-MinimumPasswordLength', 'msDS-MaximumPasswordAge'
    )
    try {
        $result.AccountRow = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-ResultantPSO', 'msDS-SupportedEncryptionTypes',
            'userAccountControl', 'pwdLastSet' `
                -DistinguishedName $dns)
        $result.PsoRow = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter $psoFilter -Attribute $psoAttrs)
        $result.PsoReadable = Test-MtAnssiAdPsoReadable -Row $result.PsoRow
        if (-not $result.PsoReadable) {
            $result.Note = 'The ANSSI PSO/AES exception could not be verified: the identity ' +
            "$($context.SafeIdentity) cannot read the fine-grained password policies (PSO)."
        } elseif ($result.PsoRow | Where-Object {
                @($_.Attribute['objectClass']) -contains 'msDS-PasswordSettings' -and (
                    -not @($_.Attribute['msDS-MaximumPasswordAge'])[0] -or
                    -not @($_.Attribute['whenChanged'])[0]
                )
            }) {
            $result.PsoReadable = $false
            $result.Note = 'The ANSSI PSO/AES exception could not be verified: required PSO ' +
            "attributes could not be read by $($context.SafeIdentity)."
        }
    } catch {
        $subject = 'The fine-grained password policies and encryption types for the SPN exception'
        $reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ -Subject $subject `
            -SafeIdentity $context.SafeIdentity
        $result.Note = "The ANSSI PSO/AES exception could not be verified: $reason"
    }
    return $result
}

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

function Test-MtAnssiAdSpnPso {
    <#
    .SYNOPSIS
    Checks whether a PSO satisfies ANSSI's SPN exception length and expiry rules.

    .DESCRIPTION
    Returns $true when the PSO has msDS-MinimumPasswordLength >= 32 and msDS-MaximumPasswordAge
    > 0 and < 1095 days (3 years). Fails closed ($false) if any value is missing or invalid.

    .PARAMETER PsoRow
    The LDAP row of the msDS-PasswordSettings object.

    .EXAMPLE
    Test-MtAnssiAdSpnPso -PsoRow $pso

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $PsoRow
    )

    if ($null -eq $PsoRow) { return $false }
    $minLen = 0
    $rawLen = [string]@($PsoRow.Attribute['msDS-MinimumPasswordLength'])[0]
    if (-not [int]::TryParse($rawLen, [ref]$minLen) -or $minLen -lt 32) { return $false }

    $ticks = 0L
    $rawAge = [string]@($PsoRow.Attribute['msDS-MaximumPasswordAge'])[0]
    if (-not [long]::TryParse($rawAge, [ref]$ticks)) { return $false }
    if ($ticks -eq [long]::MinValue -or $ticks -ge 0) { return $false }
    $maxAge = [timespan]::FromTicks(-$ticks)
    return ($maxAge.TotalDays -lt 1095)
}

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

    .PARAMETER AccountRow
    The LDAP row for the candidate with msDS-ResultantPSO, msDS-SupportedEncryptionTypes,
    userAccountControl and pwdLastSet, read together by Read-MtAnssiAdSpnExceptionData so the
    exception never mixes a fresh read with the values Maester cached earlier.

    .PARAMETER PsoByDn
    Hashtable mapping PSO distinguished names to their LDAP rows.

    .PARAMETER PsoReadable
    Whether the identity can read PSOs, from Read-MtAnssiAdSpnExceptionData.

    .EXAMPLE
    Test-MtAnssiAdSpnException -AccountRow $row -PsoByDn $byDn -PsoReadable $true

    Returns $true if exempted, $false otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $AccountRow,
        [Parameter(Mandatory)] [hashtable] $PsoByDn,
        [Parameter(Mandatory)] [bool] $PsoReadable
    )

    if (-not $PsoReadable -or $null -eq $AccountRow) { return $false }
    if (-not (Test-MtAnssiAdSpnEncryption -AccountRow $AccountRow `
                -UserAccountControl @($AccountRow.Attribute['userAccountControl'])[0])) {
        return $false
    }
    $psoDn = [string]@($AccountRow.Attribute['msDS-ResultantPSO'])[0]
    if (-not $psoDn) { return $false }

    $pso = $PsoByDn[$psoDn]
    if (-not (Test-MtAnssiAdSpnPso -PsoRow $pso)) { return $false }

    $pwdLastSet = ConvertFrom-MtAnssiAdFileTime -Value @($AccountRow.Attribute['pwdLastSet'])
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $whenChanged = [datetime]::MinValue
    $rawChanged = [string]@($pso.Attribute['whenChanged'])[0] -replace '\..*$'
    if (-not $pwdLastSet.Read -or $null -eq $pwdLastSet.Date -or
        -not [datetime]::TryParseExact(
            $rawChanged, 'yyyyMMddHHmmss', $invariant, $styles, [ref]$whenChanged)) {
        return $false
    }
    return ($pwdLastSet.Date -gt $whenChanged)
}
