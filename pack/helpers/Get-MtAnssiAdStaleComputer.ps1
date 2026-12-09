function Get-MtAnssiAdStaleComputer {
    <#
    .SYNOPSIS
    Finds the enabled computer accounts with an old date attribute.

    .DESCRIPTION
    Goes through the computer accounts once and skips the disabled ones. An enabled computer is
    stale when the chosen date attribute is before Cutoff. A computer without a value is stale only
    when NullIsStale is set.

    A computer that cannot be assessed is counted in UnknownCount and is never stale: its Enabled
    state is $null, because the directory did not return it, or it is enabled, has no value and
    NullIsStale is not set. The caller must not pass a test while UnknownCount is not 0.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Attribute
    The date attribute of the computer account to check, PasswordLastSet or LastLogonDate.

    .PARAMETER Cutoff
    Computers whose date is before this date are stale.

    .PARAMETER NullIsStale
    Treat a computer without a value as stale.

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

        [switch] $NullIsStale
    )

    $enabledCount = 0
    $unknownCount = 0
    $stale = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Computer) {
        if ($null -eq $item.Enabled) {
            $unknownCount++
            continue
        }
        if ($item.Enabled -ne $true) { continue }
        $enabledCount++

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
