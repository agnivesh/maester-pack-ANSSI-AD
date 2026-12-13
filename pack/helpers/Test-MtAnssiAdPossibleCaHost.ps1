function Test-MtAnssiAdPossibleCaHost {
    <#
    .SYNOPSIS
    Tells whether a right may be the one that the host of a CA has on the objects of its CA.

    .DESCRIPTION
    A host that was not accepted (Get-MtAnssiAdCaHost) still has its rights, and they must not be
    reported as certain findings. Only the objects of that CA count: no host is expected to
    have rights on the objects that all CAs share. The trustee is the computer with the name of
    the host when it is known (CandidateSid). When the host was not found among the computers
    of the domain, it may be any account of another domain.

    .PARAMETER Row
    The right, a row of Get-MtAnssiAdAceControl.

    .PARAMETER CaHost
    The hosts that were not accepted.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Test-MtAnssiAdPossibleCaHost -Row $row -CaHost $read.UnverifiedHost -DomainSid $sid

    Returns $true for a right of the host of a CA in another domain on the AIA object of the CA.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Row,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $CaHost,
        [Parameter(Mandatory)] [string] $DomainSid
    )

    $isOther = $Row.Sid -like 'S-1-5-21-*' -and $Row.Sid -notlike "$DomainSid-*"
    foreach ($item in $CaHost) {
        if ($item.OwnDn -notcontains $Row.DistinguishedName) { continue }
        $isMatch = if ($item.CandidateSid) { $Row.Sid -eq $item.CandidateSid } else { $isOther }
        if ($isMatch) { return $true }
    }
    return $false
}
