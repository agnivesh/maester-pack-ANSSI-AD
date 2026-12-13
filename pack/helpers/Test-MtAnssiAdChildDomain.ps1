function Test-MtAnssiAdChildDomain {
    <#
    .SYNOPSIS
    Tells whether the domain is known not to be the root of its forest.

    .DESCRIPTION
    The root domain gives its name to the forest. Returns $false for it, and also when the name of
    the domain or of the forest was not read. Names are compared without regard to case.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Test-MtAnssiAdChildDomain -Domain $adState.Domain

    Returns $true for child.contoso.com in the forest contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Domain
    )

    return [bool]($Domain.Forest -and $Domain.DnsRoot -and $Domain.Forest -ne $Domain.DnsRoot)
}
