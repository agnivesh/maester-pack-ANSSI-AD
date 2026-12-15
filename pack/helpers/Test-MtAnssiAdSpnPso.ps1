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
    if ($ticks -eq [long]::MinValue -or $ticks -eq 0) { return $false }
    $maxAge = [timespan]::FromTicks([Math]::Abs($ticks))
    return ($maxAge.TotalDays -lt 1095)
}
