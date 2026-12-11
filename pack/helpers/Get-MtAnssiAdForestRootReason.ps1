function Get-MtAnssiAdForestRootReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a test that needs the forest root domain, or nothing.

    .DESCRIPTION
    Some objects exist only in the forest root domain, such as the trusts with other forests. A
    test that reads them in another domain of the forest finds none and would pass although it
    checked nothing, so it asks this function first and skips with the reason it returns.

    The domain is the forest root when its DNS name is the name of the forest. When either name was
    not read, the function cannot tell, and returns a reason as well.

    .PARAMETER Domain
    The Domain object returned by Get-MtADDomainState, with its DnsRoot and Forest names.

    .EXAMPLE
    Get-MtAnssiAdForestRootReason -Domain $adState.Domain

    Returns $null in the forest root domain, otherwise a sentence that names the root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Domain
    )

    $dnsRoot = [string]$Domain.DnsRoot
    $forest = [string]$Domain.Forest
    if (-not $dnsRoot -or -not $forest) {
        return 'The test cannot tell whether the scanned domain is the forest root: the domain ' +
            'controller did not return the name of the domain or of the forest.'
    }
    if ($dnsRoot -eq $forest) {
        return $null
    }

    $safeDomain = Get-MtSafeMarkdown $dnsRoot
    $safeForest = Get-MtSafeMarkdown $forest
    return "The scanned domain $safeDomain is not the forest root domain $safeForest, which " +
        'holds the objects this test reads. Run the pack against the forest root domain to ' +
        'assess them.'
}
