function Select-MtAnssiAdOwnDfsrRight {
    <#
    .SYNOPSIS
    Leaves out the rights of a domain controller on its own DFSR settings.

    .DESCRIPTION
    The default permissions of the DFSR classes give full control to the creator of an object
    (Microsoft, ms-DFSR-LocalSettings class), and a domain controller creates the settings below
    its own computer account. Read-only domain controllers are not in the privileged set, so
    these rights would be reported. A row is left out when the trustee is a domain controller
    and the object is below its own account. Every other row is returned.

    .PARAMETER Row
    The rows of Get-MtAnssiAdUntrustedRight.

    .PARAMETER Controller
    The domain controllers, from Get-MtAnssiAdDomainController.

    .EXAMPLE
    Select-MtAnssiAdOwnDfsrRight -Row $rows -Controller $controllers

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Controller
    )

    $accountBySid = @{}
    foreach ($item in $Controller) {
        $sid = ConvertFrom-MtAnssiAdSidValue -Value $item.Computer.Sid
        if ($sid) { $accountBySid[$sid] = [string]$item.Computer.DistinguishedName }
    }
    foreach ($item in $Row) {
        $own = $accountBySid[[string]$item.Sid]
        $isOwn = $own -and (Test-MtAnssiAdDnBelow -ContainerDn $own `
                -DistinguishedName $item.DistinguishedName)
        if (-not $isOwn) { $item }
    }
}
