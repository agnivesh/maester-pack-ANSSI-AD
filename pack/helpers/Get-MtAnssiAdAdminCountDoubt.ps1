function Get-MtAnssiAdAdminCountDoubt {
    <#
    .SYNOPSIS
    Tells whether the adminCount check may not pass, because something may be missing.

    .DESCRIPTION
    Returns $true when an account could not be assessed, when no account returned adminCount 1
    (the identity probably cannot read it), or when List Object mode may be on or Maester did not
    return the configuration (ListObjectGap of Get-MtAnssiAdPrivilegedAccount): an account can
    then be hidden from the search without a trace. A finding still fails; a doubt only keeps
    the check from passing.

    .PARAMETER Split
    The result of Select-MtAnssiAdAdminCountAccount.

    .PARAMETER HasOne
    True when the search returned an account with adminCount 1.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Get-MtAnssiAdAdminCountDoubt -Split $split -HasOne $true -Privileged $privileged

    Returns $false when nothing is in doubt.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Split,
        [Parameter(Mandatory)] [bool] $HasOne,
        [Parameter(Mandatory)] [object] $Privileged
    )

    return $Split.Unassessed -gt 0 -or -not $HasOne -or [bool]$Privileged.ListObjectGap
}
