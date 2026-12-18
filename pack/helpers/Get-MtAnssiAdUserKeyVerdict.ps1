function Get-MtAnssiAdUserKeyVerdict {
    <#
    .SYNOPSIS
    Judges a key credential on a privileged user account.

    .DESCRIPTION
    A key of another source than AD, a FIDO key and a FEK key are listed: the directory cannot
    check them. A key from AD with usage NGC is listed when its DeviceId is a computer of the
    domain, and a finding without a device or with another device. When the device lookup failed
    the key is not assessed. Any other usage is a finding.

    .PARAMETER Value
    The parsed value.

    .PARAMETER Verdict
    The verdict object of Get-MtAnssiAdKeyCredentialVerdict, with Usage and Source set.

    .PARAMETER Resolved
    The device GUIDs that are computers of the domain.

    .PARAMETER DeviceGap
    The sentence of a failed device lookup, or empty.

    .EXAMPLE
    Get-MtAnssiAdUserKeyVerdict -Value $value -Verdict $verdict -Resolved @() -DeviceGap ''
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Value,
        [Parameter(Mandatory)] [object] $Verdict,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Resolved,
        [AllowEmptyString()] [string] $DeviceGap = ''
    )

    $unchecked = 'written by Windows Hello for Business or a security key; its owner ' +
        'cannot be checked from the directory'
    if ($Value.Usage -notin 1, 7, 8) {
        $Verdict.Why = "key usage $($Value.Usage) is not one that MS-ADTS 2.2.20 lists"
    } elseif ($Value.Usage -ne 1 -or $Value.Source -ne 0) {
        $Verdict.Kind = 'Listed'
        $Verdict.Why = $unchecked
    } elseif (-not $Value.DeviceId) {
        $Verdict.Why = 'a key made in AD with no device'
    } elseif ($Value.DeviceId -in $Resolved) {
        $Verdict.Kind = 'Listed'
        $Verdict.Why = 'made on a computer of this domain (Windows Hello for Business)'
    } elseif ($DeviceGap) {
        $Verdict.Kind = 'Unassessed'
        $Verdict.Why = 'the computer that made the key could not be looked up'
    } else {
        $Verdict.Why = 'a key made in AD on no computer of this domain'
    }
    return $Verdict
}
