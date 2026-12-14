function Get-MtAnssiAdSysvolLocalSetting {
    <#
    .SYNOPSIS
    Matches CN=DFSR-LocalSettings rows to the domain controllers and counts missing ones.

    .DESCRIPTION
    Maps each CN=DFSR-LocalSettings row to its parent computer distinguished name, returns Name and
    Value (msDFSR-Flags) for each domain controller that has one, and counts the controllers that
    have a distinguished name, are not in Missing, and have no CN=DFSR-LocalSettings row returned.
    Settings of computers that are not domain controllers are left out.

    .PARAMETER Row
    The rows returned by the search for CN=DFSR-LocalSettings.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Missing
    The controllers without a DFSR SYSVOL subscription, excluded from the missing-local count.

    .EXAMPLE
    Get-MtAnssiAdSysvolLocalSetting -Row $localRead.Row -Controller $Controller -Missing $Missing

    Returns Local (Name and Value entries) and MissingCount.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowEmptyCollection()] [object[]] $Missing = @()
    )

    $byParent = @{}
    foreach ($item in $Row) {
        $byParent[($item.DistinguishedName -replace '^CN=DFSR-LocalSettings,', '')] = $item
    }
    $skipDn = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Missing | ForEach-Object { [string]$_.Computer.DistinguishedName }),
        [System.StringComparer]::OrdinalIgnoreCase)

    $local = [System.Collections.Generic.List[object]]::new()
    $missingCount = 0
    foreach ($item in $Controller) {
        $dn = [string]$item.Computer.DistinguishedName
        if (-not $dn) { continue }
        $match = $byParent[$dn]
        if ($match) {
            $local.Add([pscustomobject]@{
                    Name  = [string]$item.Computer.Name
                    Value = [string]@($match.Attribute['msDFSR-Flags'])[0] })
        } elseif (-not $skipDn.Contains($dn)) {
            $missingCount++
        }
    }
    return [pscustomobject]@{ Local = $local.ToArray(); MissingCount = $missingCount }
}
