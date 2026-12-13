function Select-MtAnssiAdCountedPrivilegedAccount {
    <#
    .SYNOPSIS
    Returns the privileged accounts that ANSSI counts against its limit.

    .DESCRIPTION
    ANSSI's count leaves out the built-in Administrator account (RID 500) and the domain
    controller accounts, and counts each account once even when several privileged groups reach
    it (Get-MtAnssiAdPrivilegedAccount already returns each account once; in one domain a
    sAMAccountName is unique, so ANSSI's two ways to count give the same number). Returns those
    accounts.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .EXAMPLE
    Select-MtAnssiAdCountedPrivilegedAccount -Privileged $privileged -Controller $controllers

    Returns the accounts to count.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller
    )

    $skip = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Controller) { $null = $skip.Add([string]$item.DistinguishedName) }
    $builtIn = "$($Privileged.DomainSid)-500"

    foreach ($account in $Privileged.Account) {
        $isBuiltIn = [string]$account.Item.Sid.Value -eq $builtIn
        if (-not $isBuiltIn -and -not $skip.Contains([string]$account.DistinguishedName)) {
            $account
        }
    }
}
