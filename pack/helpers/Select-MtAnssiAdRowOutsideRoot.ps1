function Select-MtAnssiAdRowOutsideRoot {
    <#
    .SYNOPSIS
    Leaves out the rights of accounts that are administrators through the forest root domain.

    .DESCRIPTION
    In a child domain, an account or group can be privileged only through a group of the forest
    root domain. Looks these up among the trustees of the rows (Add-MtAnssiAdRootTrustee), which
    completes the trusted set of the context, and returns the rows of the others. Every row is
    returned in the forest root domain, and when the groups could not be read.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Row
    The rights of principals outside the trusted set, with Sid.

    .EXAMPLE
    Select-MtAnssiAdRowOutsideRoot -Context $context -Row $read.Finding

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row
    )

    Add-MtAnssiAdRootTrustee -Context $Context -Sid @($Row.Sid | Where-Object { $_ })
    foreach ($item in $Row) {
        if (-not $Context.TrustedSid.Contains([string]$item.Sid)) { $item }
    }
}
