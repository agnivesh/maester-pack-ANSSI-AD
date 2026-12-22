function ConvertTo-MtAnssiAdLockoutIntervalText {
    <#
    .SYNOPSIS
    Formats a raw AD interval attribute value for lockoutDuration or lockOutObservationWindow.

    .DESCRIPTION
    Converts a single negative 100-nanosecond tick count into a readable duration string. When
    -IsDuration is specified, Int64.MinValue (-9223372036854775808) and 0 map to 'Manual unlock'.
    Missing or invalid values return 'Not read'.

    .PARAMETER Value
    The raw attribute value array from Search-MtAnssiAdLdap.

    .PARAMETER IsDuration
    Treats Int64.MinValue and 0 as 'Manual unlock' for lockoutDuration.

    .EXAMPLE
    ConvertTo-MtAnssiAdLockoutIntervalText -Value @('-18000000000')

    Returns '30 minutes'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Value,

        [switch] $IsDuration
    )

    $items = @($Value | Where-Object { $null -ne $_ })
    $ticks = 0L
    if ($items.Count -ne 1 -or -not [long]::TryParse([string]$items[0], [ref]$ticks)) {
        return 'Not read'
    }
    if ($ticks -eq [long]::MinValue -or $ticks -eq 0L) {
        if ($IsDuration) { return 'Manual unlock' }
        return 'Not read'
    }
    if ($ticks -gt 0L) { return 'Not read' }

    $span = [timespan]::FromTicks(-$ticks)
    if ($span.TotalMinutes -ge 1 -and ($span.TotalSeconds % 60) -eq 0) {
        return "$([long]$span.TotalMinutes) minutes"
    }
    return $span.ToString()
}

function Read-MtAnssiAdDomainIntAttribute {
    <#
    .SYNOPSIS
    Parses a single-valued integer attribute from an LDAP attribute hashtable.

    .DESCRIPTION
    Returns Valid = $true and the parsed integer when the attribute holds exactly one parseable
    32-bit integer value; otherwise returns Valid = $false.

    .PARAMETER Attribute
    The Attribute hashtable of an LDAP row.

    .PARAMETER Name
    The attribute name to parse.

    .EXAMPLE
    Read-MtAnssiAdDomainIntAttribute -Attribute $row.Attribute -Name 'lockoutThreshold'

    Returns an object with Valid and Value properties.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Attribute,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $values = @($Attribute[$Name] | Where-Object { $null -ne $_ })
    $parsed = 0
    if ($values.Count -ne 1 -or -not [int]::TryParse([string]$values[0], [ref]$parsed)) {
        return [pscustomobject]@{ Valid = $false; Value = 0 }
    }
    return [pscustomobject]@{ Valid = $true; Value = $parsed }
}

function Get-MtAnssiAdDomainPolicyWeakness {
    <#
    .SYNOPSIS
    Evaluates lockoutThreshold and minPwdLength against recommended thresholds.

    .DESCRIPTION
    Returns a list of weakness descriptions when lockoutThreshold is 0 or exceeds MaxThreshold, or
    when minPwdLength is below MinLength. Returns an empty array when compliant.

    .PARAMETER LockoutThreshold
    The parsed lockoutThreshold value.

    .PARAMETER MinPwdLength
    The parsed minPwdLength value.

    .PARAMETER MaxThreshold
    The maximum allowed lockoutThreshold.

    .PARAMETER MinLength
    The minimum required minPwdLength.

    .EXAMPLE
    Get-MtAnssiAdDomainPolicyWeakness -LockoutThreshold 0 -MinPwdLength 7

    Returns two weakness descriptions.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [int] $LockoutThreshold,

        [Parameter(Mandatory)]
        [int] $MinPwdLength,

        [int] $MaxThreshold = 5,

        [int] $MinLength = 15
    )

    $weakness = [System.Collections.Generic.List[string]]::new()
    if ($LockoutThreshold -le 0) {
        $weakness.Add("lockoutThreshold is $LockoutThreshold (account lockout is disabled; " +
            "maximum recommended is $MaxThreshold)")
    } elseif ($LockoutThreshold -gt $MaxThreshold) {
        $weakness.Add("lockoutThreshold is $LockoutThreshold (exceeds maximum recommended of " +
            "$MaxThreshold)")
    }
    if ($MinPwdLength -lt $MinLength) {
        $weakness.Add("minPwdLength is $MinPwdLength (below minimum recommended of $MinLength)")
    }
    return [string[]]$weakness.ToArray()
}

function Get-MtAnssiAdDomainLockoutPolicy {
    <#
    .SYNOPSIS
    Validates and evaluates the domain root password and lockout policy attributes.

    .DESCRIPTION
    Ensures the domain root row was returned and that lockoutThreshold and minPwdLength are
    present, single-valued integers. Evaluates compliance against MaxThreshold and MinLength and
    formats lockoutDuration and lockOutObservationWindow.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for the domainDNS root.

    .PARAMETER Context
    The read context returned by Get-MtAnssiAdReadContext.

    .PARAMETER MaxThreshold
    The maximum allowed lockoutThreshold (default 5).

    .PARAMETER MinLength
    The minimum required minPwdLength (default 15).

    .EXAMPLE
    Get-MtAnssiAdDomainLockoutPolicy -Row $rows -Context $context

    Returns a policy evaluation object with Reason, IsCompliant, and attribute values.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Context,

        [int] $MaxThreshold = 5,

        [int] $MinLength = 15
    )

    $rows = @($Row | Where-Object { $null -ne $_ })
    if ($rows.Count -ne 1) {
        $reason = "The domain password and lockout policy settings were not returned as " +
            "expected by the pack's read as $($Context.SafeIdentity). Every domain has a root: " +
            "the identity may lack read access.$($Context.CredentialNote)"
        return [pscustomobject]@{ Reason = $reason }
    }

    $attrs = $rows[0].Attribute
    $parsed = @{}
    foreach ($name in @('lockoutThreshold', 'minPwdLength')) {
        $item = Read-MtAnssiAdDomainIntAttribute -Attribute $attrs -Name $name
        if (-not $item.Valid) {
            $reason = "The domain attribute $name could not be read or parsed as " +
                "$($Context.SafeIdentity). The identity may lack read access to the " +
                "Domain-Password property set.$($Context.CredentialNote)"
            return [pscustomobject]@{ Reason = $reason }
        }
        $parsed[$name] = $item.Value
    }

    $weakness = @(Get-MtAnssiAdDomainPolicyWeakness `
            -LockoutThreshold $parsed['lockoutThreshold'] `
            -MinPwdLength $parsed['minPwdLength'] `
            -MaxThreshold $MaxThreshold -MinLength $MinLength)
    return [pscustomobject]@{
        Reason            = $null
        IsCompliant       = ($weakness.Count -eq 0)
        LockoutThreshold  = $parsed['lockoutThreshold']
        MinPwdLength      = $parsed['minPwdLength']
        LockoutDuration   = ConvertTo-MtAnssiAdLockoutIntervalText `
            -Value $attrs['lockoutDuration'] -IsDuration
        ObservationWindow = ConvertTo-MtAnssiAdLockoutIntervalText `
            -Value $attrs['lockOutObservationWindow']
        Weakness          = $weakness
    }
}
