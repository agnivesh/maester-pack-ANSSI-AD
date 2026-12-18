function Get-MtAnssiAdMachineKeyVerdict {
    <#
    .SYNOPSIS
    Words a key credential on a domain controller or privileged computer account.

    .DESCRIPTION
    Microsoft documents that domain-joined devices register a key for their own computer account,
    and documents no property of that key that a planted key could not copy. The value is
    therefore always listed (Kind Listed), with a sentence that says whether its device ID is the
    objectGUID of the account, which the pack takes to be the own-device sign.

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

    $own = $Holder.Guid -and $Value.DeviceId -eq $Holder.Guid
    $Verdict.Why = if ($own) {
        'its device ID is the objectGUID of the account itself, as for a key that the computer ' +
        'registered for itself'
    } else {
        'its device ID is not the objectGUID of the account; the directory cannot tell whether ' +
        'it is a key of another device or a planted one'
    }
    return $Verdict
}
