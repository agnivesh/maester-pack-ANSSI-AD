function Format-MtAnssiAdForestRootNote {
    <#
    .SYNOPSIS
    Writes the sentences that say who was not checked because the domain is not the forest root.

    .DESCRIPTION
    The Enterprise Admins group of the forest root domain is a member of Administrators in every
    domain of the forest. A domain controller of another domain does not hold its members, so a
    check of the privileged accounts leaves them out, whatever its verdict. A run against the root
    cannot follow the members that belong to other domains, so an account of this domain that is
    only in that group is not judged there either. Returns the sentences,
    escaped and followed by a space, or an empty string for any domain that is not known to be a
    child domain.

    .PARAMETER Domain
    The domain, as collected for the Domain category (DnsRoot, Forest).

    .EXAMPLE
    Format-MtAnssiAdForestRootNote -Domain $adState.Domain

    Returns '' in the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Domain
    )

    if (-not (Test-MtAnssiAdChildDomain -Domain $Domain)) { return '' }
    return 'The members of Enterprise Admins of the forest root domain ' +
    "$(Get-MtSafeMarkdown ([string]$Domain.Forest)), who administer this domain too, were not " +
    'checked here: run the pack against the root domain too. Neither run judges an account of ' +
    'this domain that is an administrator only through that group. '
}
