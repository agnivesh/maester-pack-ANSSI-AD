function Get-MtAnssiAdTrustCandidate {
    <#
    .SYNOPSIS
    Names the members of privileged groups that a SID that was not collected may stand for.

    .DESCRIPTION
    A SID of the domain may be a member in the domain that was not collected, or one whose SID was
    not read, or an account whose SID and primary group were not read. A SID of another domain may
    be, or belong to, a member there. Any SID may be a foreign security principal of that very
    SID.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Sid
    The SID.

    .EXAMPLE
    Get-MtAnssiAdTrustCandidate -Context $context -Sid 'S-1-5-21-7-8-9-1105'

    Returns the names, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    $gap = $Context.TrustGap
    $name = @($gap.Foreign -eq $Sid)
    if ($Sid.StartsWith("$($Context.DomainSid)-")) {
        $name += $gap.Inside + $gap.NoSid + $gap.NoPrimary
    } elseif ($Sid -like 'S-1-5-21-*') {
        $name += $gap.Outside + @($gap.Foreign -like 'S-1-5-21-*')
    }
    $name | Select-Object -Unique
}
