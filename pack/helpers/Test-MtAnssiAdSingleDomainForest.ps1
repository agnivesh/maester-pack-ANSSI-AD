function Test-MtAnssiAdSingleDomainForest {
    <#
    .SYNOPSIS
    Says whether this domain is the only domain of its forest, as far as the directory shows.

    .DESCRIPTION
    Reads the domain cross-references of the configuration partition (Get-MtAnssiAdForestDomainSid).
    True only when they were read without a doubt and name this domain alone. A forest with other
    domains, and a read that gave a Reason, give $false: the answer is then not known.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain category and the root DSE.

    .EXAMPLE
    Test-MtAnssiAdSingleDomainForest -State $adState
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    $forest = Get-MtAnssiAdForestDomainSid -State $State
    return (-not $forest.Reason) -and @($forest.Sid).Count -eq 1
}
