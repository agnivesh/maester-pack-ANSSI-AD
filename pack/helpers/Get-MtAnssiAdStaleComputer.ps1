function Get-MtAnssiAdStaleComputer {
    <#
    .SYNOPSIS
    Finds the computer accounts with an old date attribute, by default only the enabled ones.

    .DESCRIPTION
    Goes through the computer accounts once and, unless IncludeDisabled is set, skips the disabled
    ones. A checked computer is stale when the chosen date attribute is before Cutoff. A computer
    without a value is stale only when NullIsStale is set.

    A computer that cannot be assessed is counted in UnknownCount and is never stale: without
    IncludeDisabled, its Enabled state is $null, because the directory did not return it; or it is
    checked, has no value and NullIsStale is not set. The caller must not pass a test while
    UnknownCount is not 0.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Attribute
    The date attribute of the computer account to check, PasswordLastSet or LastLogonDate.

    .PARAMETER Cutoff
    Computers whose date is before this date are stale.

    .PARAMETER NullIsStale
    Treat a computer without a value as stale.

    .PARAMETER IncludeDisabled
    Check every computer, whatever its Enabled state, disabled or not returned.

    .EXAMPLE
    Get-MtAnssiAdStaleComputer -Computer $servers -Attribute PasswordLastSet -Cutoff $date

    Returns the number of enabled computers in EnabledCount, the number of computers that could not
    be assessed in UnknownCount and, in Stale, one object per stale computer with its Computer
    account and its Date.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [Parameter(Mandatory)]
        [ValidateSet('PasswordLastSet', 'LastLogonDate')]
        [string] $Attribute,

        [Parameter(Mandatory)]
        [datetime] $Cutoff,

        [switch] $NullIsStale,

        [switch] $IncludeDisabled
    )

    $enabledCount = 0
    $unknownCount = 0
    $stale = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Computer) {
        if ($item.Enabled -eq $true) {
            $enabledCount++
        } elseif (-not $IncludeDisabled) {
            if ($null -eq $item.Enabled) { $unknownCount++ }
            continue
        }

        $date = $item.$Attribute
        if ($null -ne $date) {
            $isStale = $date -lt $Cutoff
        } elseif ($NullIsStale) {
            $isStale = $true
        } else {
            $unknownCount++
            $isStale = $false
        }

        if ($isStale) {
            $stale.Add([PSCustomObject]@{
                    Computer = $item
                    Date     = $date
                })
        }
    }

    return [PSCustomObject]@{
        EnabledCount = $enabledCount
        UnknownCount = $unknownCount
        Stale        = $stale.ToArray()
    }
}
