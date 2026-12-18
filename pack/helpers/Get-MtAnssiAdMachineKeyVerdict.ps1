function Get-MtAnssiAdMachineKeyVerdict {
    <#
    .SYNOPSIS
    Judges a key credential on a domain controller or privileged computer account.

    .DESCRIPTION
    The only expected key is the device key that the computer made for itself: usage NGC, source
    AD and a DeviceId equal to its own objectGUID. Anything else is a finding. A computer whose
    objectGUID was not read is not assessed.

    .PARAMETER Holder
    The holder, with its Guid.

    .PARAMETER Value
    The parsed value.

    .PARAMETER Verdict
    The verdict object of Get-MtAnssiAdKeyCredentialVerdict, with Usage and Source set.

    .EXAMPLE
    Get-MtAnssiAdMachineKeyVerdict -Holder $item -Value $value -Verdict $verdict
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Holder,
        [Parameter(Mandatory)] [object] $Value,
        [Parameter(Mandatory)] [object] $Verdict
    )

    if (-not $Holder.Guid) {
        $Verdict.Kind = 'Unassessed'
        $Verdict.Why = 'the objectGUID of the account was not read'
    } elseif ($Value.Usage -eq 1 -and $Value.Source -eq 0 -and
        $Value.DeviceId -eq $Holder.Guid) {
        $Verdict.Kind = 'Listed'
        $Verdict.Why = 'its own device key, which a computer registers for itself'
    } else {
        $Verdict.Why = 'not the device key of the account: its device is not the account itself'
    }
    return $Verdict
}
