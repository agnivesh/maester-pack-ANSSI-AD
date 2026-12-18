function Get-MtAnssiAdKeyDeviceId {
    <#
    .SYNOPSIS
    Lists the device identifiers of the keys of privileged users that were made in AD.

    .DESCRIPTION
    Returns the distinct DeviceId (GUID text) of the valid values of User holders with usage NGC
    (1), source AD (0) and a device. Keys of other sources and usages are not verified by a
    device lookup.

    .PARAMETER Holder
    The holders of Select-MtAnssiAdKeyCredentialHolder.

    .EXAMPLE
    Get-MtAnssiAdKeyDeviceId -Holder $holders
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Holder
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Holder | Where-Object { $_.Role -eq 'User' }) {
        $keys = @($item.Value | Where-Object {
                $_.Valid -and $_.Usage -eq 1 -and $_.Source -eq 0 -and $_.DeviceId })
        foreach ($key in $keys) { [void]$wanted.Add($key.DeviceId) }
    }
    return [string[]]@($wanted)
}
