function Get-MtAnssiAdOwnerFinding {
    <#
    .SYNOPSIS
    Groups the objects older than 7 days whose owner ANSSI does not expect, by owner.

    .DESCRIPTION
    ANSSI expects users, computers, managed service accounts, groups, organizational units and
    GPOs to be owned by Domain Admins (the domain SID followed by 512), Enterprise Admins (the
    SID of the forest root domain followed by 519), Administrators (S-1-5-32-544) or SYSTEM
    (S-1-5-18). Objects created in the last 7 days are left out; an object without a creation
    date is checked. An object whose owner was not read is left out, and so is one whose owner
    has RID 519 when the SID of the forest root domain is not known, or whose class is hidden
    (ClassHidden): the caller counts them as not assessed (Get-MtAnssiAdUnreadOwner).

    Returns one object per unexpected owner with OwnerSid, OwnerName (the name of the owner when
    it is one of the objects given, otherwise empty), ObjectCount and Example (up to 3 object
    names), the owners with the most objects first, then by SID.

    .PARAMETER Object
    The objects, as Search-MtAnssiAdObjectOwner returns them.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .PARAMETER Now
    The current date, from which the 7 days are counted.

    .EXAMPLE
    Get-MtAnssiAdOwnerFinding -Object $objects -DomainSid $sid -ForestRootSid $rootSid -Now $now

    Returns the unexpected owners.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $cutoff = $Now.AddDays(-7)
    $expected = Get-MtAnssiAdExpectedOwnerPattern -DomainSid $DomainSid `
        -ForestRootSid $ForestRootSid
    $nameBySid = @{}
    $Object.Where({ $_.Sid }).ForEach({ $nameBySid[[string]$_.Sid] = $_.Name })
    $byOwner = @{}
    foreach ($item in $Object.Where({ -not $_.ClassHidden })) {
        $owner = [string]$item.OwnerSid
        if (-not $owner -or $item.Created -gt $cutoff -or $owner -match $expected) { continue }
        if (-not $byOwner.ContainsKey($owner)) {
            $byOwner[$owner] = [PSCustomObject]@{
                OwnerSid    = $owner
                OwnerName   = [string]$nameBySid[$owner]
                ObjectCount = 0
                Example     = [System.Collections.Generic.List[string]]::new()
            }
        }
        $finding = $byOwner[$owner]
        $finding.ObjectCount++
        if ($finding.Example.Count -lt 3) { $finding.Example.Add([string]$item.Name) }
    }

    $mostFirst = @{ Expression = 'ObjectCount'; Descending = $true }
    return @($byOwner.Values | Sort-Object -Property $mostFirst, OwnerSid)
}
