function Get-MtAnssiAdAbsentPrivilegedGroup {
    <#
    .SYNOPSIS
    Returns the SIDs of the privileged groups that the domain holds but that were not returned.

    .DESCRIPTION
    Every domain holds the operator groups and Domain Controllers, and the forest root domain
    holds Schema Admins and Enterprise Admins. The members of a group that was not returned are
    not known. Administrators and Domain Admins are not looked for here: without them the
    privileged accounts are not listed at all. Key Admins and Enterprise Key Admins do not exist
    in older domains: they count when only a search by their SID found them (KeyAdmin).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index and DomainSid.

    .PARAMETER Domain
    The domain, as collected for the Domain category.

    .EXAMPLE
    Get-MtAnssiAdAbsentPrivilegedGroup -Result $privileged -Domain $adState.Domain

    Returns S-1-5-32-550 when Print Operators was not returned.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $Domain
    )

    $expected = @('S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551',
        "$($Result.DomainSid)-516")
    $isChild = Test-MtAnssiAdChildDomain -Domain $Domain
    if (-not $isChild) { $expected += "$($Result.DomainSid)-518", "$($Result.DomainSid)-519" }
    # These two need not exist, but a search without the class found them.
    $expected += @($Result.KeyAdmin | Where-Object {
            $_ -and -not $Result.Index.ByDn.ContainsKey($_.DistinguishedName) } |
            ForEach-Object { $_.Sid })
    $expected | Where-Object { $null -eq $Result.Index.BySid[$_] }
}
