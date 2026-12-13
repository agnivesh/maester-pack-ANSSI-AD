function Read-MtAnssiAdRootPartitionSid {
    <#
    .SYNOPSIS
    Reads the SID of the forest root domain from its cross-reference object.

    .DESCRIPTION
    The Partitions container of the configuration partition holds a crossRef object for each
    domain of the forest, whose nCName refers to the domain. Looks for the one of the root domain,
    which the RootDSE names, and returns the SID that the domain controller gives with the
    reference. Throws when it gives none, or the search fails.

    .PARAMETER RootDse
    The RootDSE property of the state returned by Get-MtADDomainState.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdRootPartitionSid -RootDse $adState.RootDSE -Evidence $adState.ProtocolEvidence

    Returns the SID of the forest root domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $RootDse,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence
    )

    $root = [string]$RootDse.RootDomainNamingContext
    $configuration = [string]$RootDse.ConfigurationNamingContext
    if (-not $root -or -not $configuration) {
        throw 'The RootDSE does not name the root domain and the configuration partition.'
    }
    $rows = @(Search-MtAnssiAdDnReference -Evidence $Evidence -Scope OneLevel -Attribute 'nCName' `
            -SearchBase "CN=Partitions,$configuration" `
            -Filter "(nCName=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $root))")
    foreach ($domain in $rows.Reference) {
        $isDomainSid = $domain.Sid -match '^S-1-5-21-\d+-\d+-\d+$'
        if ($isDomainSid -and $domain.DistinguishedName -eq $root) { return $domain.Sid }
    }
    throw "No SID came with the cross-reference of '$root'."
}
