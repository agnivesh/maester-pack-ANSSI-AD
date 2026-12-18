function Get-MtAnssiAdUserKeyVerdict {
    <#
    .SYNOPSIS
    Judges a key credential on a privileged user account.

    .DESCRIPTION
    A key of another source than AD (Microsoft documents Entra ID as a source: its device ID is
    then an Entra device ID, which this directory cannot look up), a FIDO or FEK key, a key with
    no device ID and a key with an unknown usage are listed. A key from AD with usage NGC has the
    objectGUID of a computer as its device ID (Microsoft). It is listed when that computer is in
    this domain, not assessed when the lookup failed, a finding when this domain is the only one
    of the forest, and listed otherwise, because the computer may belong to another domain.

    .PARAMETER Value
    The parsed value.

    .PARAMETER Verdict
    The verdict object of Get-MtAnssiAdKeyCredentialVerdict, with Usage and Source set.

    .PARAMETER Resolved
    The device GUIDs that are computers of the domain.

    .PARAMETER DeviceGap
    The sentence of a failed device lookup, or empty.

    .PARAMETER SingleDomain
    True when this domain is the only one of the forest.

    .EXAMPLE
    Get-MtAnssiAdUserKeyVerdict -Value $value -Verdict $verdict -Resolved @() -DeviceGap ''
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Value,
        [Parameter(Mandatory)] [object] $Verdict,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Resolved,
        [AllowEmptyString()] [string] $DeviceGap = '',
        [switch] $SingleDomain
    )

    if ($Value.Usage -ne 1 -or $Value.Source -ne 0) {
        $Verdict.Why = 'written by Windows Hello for Business, Entra ID or a security key; its ' +
            'owner cannot be checked from this directory'
    } elseif (-not $Value.DeviceId) {
        $Verdict.Why = 'a key made in AD with no device ID; the directory cannot say who made it'
    } elseif ($Value.DeviceId -in $Resolved) {
        $Verdict.Why = 'made on a computer of this domain (Windows Hello for Business)'
    } elseif ($DeviceGap) {
        $Verdict.Kind = 'Unassessed'
        $Verdict.Why = 'the computer that made the key could not be looked up'
    } elseif ($SingleDomain) {
        $Verdict.Kind = 'Finding'
        $Verdict.Why = 'a key whose device is not known here: it is made in AD on no computer ' +
            'of this domain, the only domain of the forest, so the device was deleted and the ' +
            'key is left over, or the key was planted'
    } else {
        $Verdict.Why = 'made in AD on no computer of this domain; the computer may belong to ' +
            'another domain of the forest, which this test cannot read'
    }
    return $Verdict
}
