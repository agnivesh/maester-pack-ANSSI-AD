function Get-MtAnssiAdPasswordPolicyWeakness {
    <#
    .SYNOPSIS
    Lists what makes a password policy weak for a privileged account, by ANSSI's rule.

    .DESCRIPTION
    ANSSI recommends, for privileged accounts, a minimum length of 8 characters or more and a
    forced change at most every 3 years. Returns the weaknesses as text: 'minimum length N'
    below 8, 'passwords never expire' for a maximum age of 0 (Maester gives 0 for the value
    "never"), 'maximum age N days' above 3 years (1095 days). Returns an object whose Weakness
    holds them (empty when the policy is strong), or $null when the length or the age was not
    read: the policy cannot then be judged.

    .PARAMETER MinLength
    The minimum password length of the policy.

    .PARAMETER MaxAge
    The maximum password age of the policy, as a time span.

    .EXAMPLE
    Get-MtAnssiAdPasswordPolicyWeakness -MinLength 7 -MaxAge ([timespan]::FromDays(42))

    Returns an object whose Weakness is 'minimum length 7'.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $MinLength,
        [AllowNull()] [object] $MaxAge
    )

    $length = 0
    if (-not [int]::TryParse([string]$MinLength, [ref]$length) -or $MaxAge -isnot [timespan]) {
        return $null
    }
    $weakness = [System.Collections.Generic.List[string]]::new()
    if ($length -lt 8) { $weakness.Add("minimum length $length") }
    if ($MaxAge -eq [timespan]::Zero) {
        $weakness.Add('passwords never expire')
    } elseif ($MaxAge.TotalDays -gt 1095) {
        $weakness.Add("maximum age $([int]$MaxAge.TotalDays) days")
    }
    return [pscustomobject]@{ Weakness = [string[]]$weakness.ToArray() }
}
