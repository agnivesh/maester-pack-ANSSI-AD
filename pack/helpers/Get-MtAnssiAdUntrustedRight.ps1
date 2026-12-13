function Get-MtAnssiAdUntrustedRight {
    <#
    .SYNOPSIS
    Lists the dangerous rights of untrusted principals on the objects that could be judged.

    .DESCRIPTION
    Runs Get-MtAnssiAdAceControl with the trusted set of the context on every object whose
    entries were read, those that are only partly assessed included. In a child domain, a
    principal that is privileged through a group of the forest root is trusted too
    (Add-MtAnssiAdRootTrustee). The others are left to
    Write-MtAnssiAdPermissionVerdict, which counts them. With Level, every row gets that ANSSI
    level: some checkpoints have only one.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Object
    The objects, as Read-MtAnssiAdPermission returns them.

    .PARAMETER Rule
    The rights to look for; those of Get-MtAnssiAdAceRule without it.

    .PARAMETER Level
    The one ANSSI level of the check, or 0.

    .EXAMPLE
    Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object

    Returns the rows to give to Write-MtAnssiAdPermissionVerdict.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [AllowEmptyCollection()]
        [object[]] $Rule = @(),

        [ValidateRange(0, 4)]
        [int] $Level = 0
    )

    $judged = @($Object | Where-Object { $null -ne $_.Ace })
    $rows = @(Get-MtAnssiAdAceControl -Object $judged -TrustedSid $Context.TrustedSid -Rule $Rule)
    Add-MtAnssiAdRootTrustee -Context $Context -Sid @($rows | ForEach-Object { $_.Sid })
    foreach ($row in $rows) {
        if ($Context.TrustedSid.Contains([string]$row.Sid)) { continue }
        if ($Level -gt 0) { $row.Level = $Level }
        $row
    }
}
