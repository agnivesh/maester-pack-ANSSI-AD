function Get-MtAnssiAdForestRoot {
    <#
    .SYNOPSIS
    Finds the SID of the forest root domain from any domain of the forest.

    .DESCRIPTION
    Takes the SID of Get-MtAnssiAdForestRootSid: that of the domain itself, or of the trust with
    the root. When there is no such trust, as in a domain two levels below the root, or the
    trusts were not collected, it reads the cross-reference of the root domain in the
    configuration partition, of which every domain controller has a copy. Its nCName refers to the
    root domain, and the search returns the SID with it (Search-MtAnssiAdDnReference).

    Returns Sid and Reason, why the SID is not known, on one line and not escaped. One of the two
    is empty.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain category; Trusts is optional.

    .EXAMPLE
    (Get-MtAnssiAdForestRoot -State $adState).Sid

    Returns the SID of the forest root domain, for example S-1-5-21-1-2-3.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $result = [pscustomobject]@{ Sid = ''; Reason = '' }
    try {
        $result.Sid = Get-MtAnssiAdForestRootSid -Domain $State.Domain -Trust $State.Trusts
        return $result
    } catch {
        $result.Reason = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
    }
    if (-not (Test-MtAnssiAdChildDomain -Domain $State.Domain)) { return $result }

    try {
        $result.Sid = Read-MtAnssiAdRootPartitionSid -RootDse $State.RootDSE `
            -Evidence $State.ProtocolEvidence
        $result.Reason = ''
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $result.Reason = "$($result.Reason) The cross-reference of the root did not give it " +
        "either: $message"
    }
    return $result
}
