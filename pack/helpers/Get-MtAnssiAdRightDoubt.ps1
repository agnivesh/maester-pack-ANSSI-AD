function Get-MtAnssiAdRightDoubt {
    <#
    .SYNOPSIS
    Says why a right may be legitimate, or returns an empty string for a certain finding.

    .DESCRIPTION
    A row on which the caller set Certain is a finding, and so is the right of a principal that
    stands for ordinary accounts (Test-MtAnssiAdBroadSid). A row on which the caller set
    Uncertain is in doubt, for the reason in Why. For any other row the trustee decides
    (Get-MtAnssiAdTrusteeDoubt); the answer is kept in DoubtBySid of the context.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    A row of Get-MtAnssiAdAceControl, which a caller may mark with Certain, Uncertain and Why.

    .EXAMPLE
    $rows | Where-Object { -not (Get-MtAnssiAdRightDoubt -Context $context -Row $_) }

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [object] $Row
    )

    $sid = [string]$Row.Sid
    if ($Row.Certain -or (Test-MtAnssiAdBroadSid -Sid $sid)) { return '' }
    if ($Row.Uncertain) {
        $default = 'It was not collected, so it may be privileged.'
        return @($Row.Why, $default).Where({ $_ }, 'First')[0]
    }
    if (-not $Context.DoubtBySid.ContainsKey($sid)) {
        $Context.DoubtBySid[$sid] = Get-MtAnssiAdTrusteeDoubt -Context $Context -Sid $sid
    }
    return $Context.DoubtBySid[$sid]
}
