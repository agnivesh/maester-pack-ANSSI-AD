function Get-MtAnssiAdDnsZoneSetting {
    <#
    .SYNOPSIS
    Reads the zone type and the dynamic update setting stored in the dNSProperty values of a zone.

    .DESCRIPTION
    Each dNSProperty value holds a DataLength, NameLength, Flag, Version and Id (four bytes each,
    little-endian), the data and a one-byte name (Microsoft Learn, MS-DNSP 2.3.2.1). Returns Type
    and AllowUpdate, each read from the first data byte of its property:

    - Type, DSPROPERTY_ZONE_TYPE (Id 1): 1 primary, 2 secondary, 3 stub, 4 forwarder
      (MS-DNSP 2.2.5.1.1). A property without data means the documented default, a primary zone.
    - AllowUpdate, DSPROPERTY_ZONE_ALLOW_UPDATE (Id 2): 0 none, 1 nonsecure and secure
      (ZONE_UPDATE_UNSECURE), 2 secure only. Per MS-DNSP 2.3.2.1, DataLength == 0 denotes the
      documented default, 0 (ZONE_UPDATE_OFF).

    A setting whose property is missing is $null. Values shorter than the header and the name
    byte (21 bytes) are ignored.

    .PARAMETER Property
    The raw dNSProperty values of the zone.

    .EXAMPLE
    Get-MtAnssiAdDnsZoneSetting -Property $zone.Attribute['dNSProperty']

    Returns Type 1 and AllowUpdate 1 for a primary zone that accepts nonsecure updates.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Property
    )

    $setting = [pscustomobject]@{ Type = $null; AllowUpdate = $null }
    foreach ($value in $Property) {
        $bytes = [byte[]]$value
        if ($bytes.Length -lt 21) { continue }
        $id = [BitConverter]::ToUInt32($bytes, 16)
        $data = $null
        if ([BitConverter]::ToUInt32($bytes, 0) -gt 0) { $data = [int]$bytes[20] }
        if ($id -eq 1) { $setting.Type = $data ?? 1 }
        if ($id -eq 2) { $setting.AllowUpdate = $data ?? 0 }
    }
    return $setting
}
