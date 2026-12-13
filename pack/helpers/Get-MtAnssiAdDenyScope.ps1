function Get-MtAnssiAdDenyScope {
    <#
    .SYNOPSIS
    Returns the trustees whose deny entries also hold for another trustee.

    .DESCRIPTION
    A deny entry holds for a trustee when it names that trustee, or a group that holds everyone
    the trustee stands for. Two such groups are considered:

    - Everyone (S-1-1-0), except for a trustee that can hold Anonymous Logon, which is not in
      Everyone by default: Anonymous Logon itself (S-1-5-7), Network (S-1-5-2) and Pre-Windows
      2000 Compatible Access (S-1-5-32-554);
    - Authenticated Users (S-1-5-11), except for those, for Everyone, and for the guests, which
      are not authenticated users: Guests (S-1-5-32-546), the Guest account (RID 501) and Domain
      Guests (RID 514).

    .PARAMETER Sid
    The trustee of the allow entry.

    .EXAMPLE
    Get-MtAnssiAdDenyScope -Sid 'S-1-5-21-1-2-3-1105'

    Returns that SID, S-1-1-0 and S-1-5-11.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string] $Sid
    )

    $scope = [System.Collections.Generic.List[string]]::new()
    $scope.Add($Sid)
    $mayHoldAnonymous = $Sid -in @('S-1-5-7', 'S-1-5-2', 'S-1-5-32-554')
    $mayHoldGuest = $Sid -in @('S-1-1-0', 'S-1-5-32-546') -or
    $Sid -match '^S-1-5-21-\d+-\d+-\d+-(501|514)$'
    if (-not $mayHoldAnonymous) { $scope.Add('S-1-1-0') }
    if (-not $mayHoldAnonymous -and -not $mayHoldGuest) { $scope.Add('S-1-5-11') }
    return $scope.ToArray()
}
