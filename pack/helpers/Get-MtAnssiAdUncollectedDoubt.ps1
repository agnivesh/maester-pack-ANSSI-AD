function Get-MtAnssiAdUncollectedDoubt {
    <#
    .SYNOPSIS
    Says why a SID that Maester did not collect may be that of a privileged principal, if it may.

    .DESCRIPTION
    The second half of Get-MtAnssiAdTrusteeDoubt: a SID of another domain while the forest root
    domain is not known, a SID that a member of a privileged group may have
    (Get-MtAnssiAdTrustCandidate), or any SID while a privileged group hides members.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Sid
    The SID.

    .EXAMPLE
    Get-MtAnssiAdUncollectedDoubt -Context $context -Sid 'S-1-5-21-7-8-9-1105'

    Returns '' or the reason, which is not escaped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [string] $Sid
    )

    $isOther = $Sid -like 'S-1-5-21-*' -and -not $Sid.StartsWith("$($Context.DomainSid)-")
    if ($isOther -and $Context.RootGap) { return $Context.RootGap }
    $candidate = @(Get-MtAnssiAdTrustCandidate -Context $Context -Sid $Sid)
    if ($candidate) {
        return 'It was not collected, and may be, or belong to, one of these, which are or may ' +
        "be in a privileged group: $(Join-MtAnssiAdName -Name $candidate)"
    }
    if ($Context.TrustGap.Hiding.Count -eq 0) { return '' }
    return 'It was not collected, and these privileged groups hide members: ' +
    (Join-MtAnssiAdName -Name $Context.TrustGap.Hiding)
}
