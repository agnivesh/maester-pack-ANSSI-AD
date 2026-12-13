function Select-MtAnssiAdUntrustedSid {
    <#
    .SYNOPSIS
    Returns the SIDs that are not trusted for the ANSSI permission checks.

    .DESCRIPTION
    A SID is trusted only when it is in TrustedSid. The forest-wide groups (RID 498, 518, 519 and
    527) are not recognised by their RID alone: the same groups of another forest, for example
    across a trust, control nothing here by right. TrustedSid must hold them with the SID of the
    forest root domain (Get-MtAnssiAdForestRootSid), and 527 with the SID of the domain too,
    since adprep also wrote a domain-relative 527 entry in child domains (Microsoft Learn,
    domain-wide updates of Windows Server 2016). Empty values are dropped.

    .PARAMETER Sid
    The SIDs to check.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected.

    .EXAMPLE
    Select-MtAnssiAdUntrustedSid -Sid @('S-1-5-18', 'S-1-5-21-1-2-3-1105') -TrustedSid $trusted

    Returns S-1-5-21-1-2-3-1105 when only S-1-5-18 is in the trusted set.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $Sid,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    foreach ($value in $Sid) {
        if ($value -and -not $TrustedSid.Contains($value)) { $value }
    }
}
