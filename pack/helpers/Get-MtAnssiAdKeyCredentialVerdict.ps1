function Get-MtAnssiAdKeyCredentialVerdict {
    <#
    .SYNOPSIS
    Judges one key credential value of one holder.

    .DESCRIPTION
    Returns Kind (Finding, Listed or Unassessed), Why (the sentence), and Usage and Source as
    text. A value that does not follow the specification is not assessed. See
    Get-MtAnssiAdKeyCredentialJudgement for the rules.

    .PARAMETER Holder
    One holder of Select-MtAnssiAdKeyCredentialHolder.

    .PARAMETER Value
    One parsed value of the holder (ConvertFrom-MtAnssiAdKeyCredential).

    .PARAMETER Resolved
    The device GUIDs that are computers of the domain.

    .PARAMETER DeviceGap
    The sentence of a failed device lookup, or empty.

    .PARAMETER SingleDomain
    True when this domain is the only one of the forest.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialVerdict -Holder $item -Value $value -Resolved @() -DeviceGap ''
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Holder,
        [Parameter(Mandatory)] [object] $Value,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Resolved,
        [AllowEmptyString()] [string] $DeviceGap = '',
        [switch] $SingleDomain
    )

    $usageName = @{ 1 = 'NGC (Windows Hello for Business)'; 7 = 'FIDO'; 8 = 'FEK' }
    $verdict = [pscustomobject]@{ Kind = 'Listed'; Why = ''; Usage = ''; Source = '' }
    if (-not $Value.Valid) {
        $verdict.Kind = 'Unassessed'
        $verdict.Why = "the value does not follow MS-ADTS 2.2.20: $($Value.Reason)"
        return $verdict
    }
    $verdict.Usage = if ($usageName.ContainsKey([int]$Value.Usage)) {
        $usageName[[int]$Value.Usage] } else { "usage $($Value.Usage)" }
    $verdict.Source = if ($Value.Source -eq 0) { 'AD' } else { "source $($Value.Source)" }
    if ($Holder.Role -eq 'Machine') {
        return Get-MtAnssiAdMachineKeyVerdict -Holder $Holder -Value $Value -Verdict $verdict
    }
    return Get-MtAnssiAdUserKeyVerdict -Value $Value -Verdict $verdict -Resolved $Resolved `
        -DeviceGap $DeviceGap -SingleDomain:$SingleDomain
}
