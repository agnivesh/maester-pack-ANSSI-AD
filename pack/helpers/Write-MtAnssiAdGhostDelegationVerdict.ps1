function Write-MtAnssiAdGhostDelegationVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-102 and returns its verdict.

    .DESCRIPTION
    Fails when an account delegates to a service principal name that no account holds, in a
    forest where that can be told (Get-MtAnssiAdDelegationTargetStatus), unless objects may be
    hidden from the search (List Object mode): the names are then only candidates, listed in the
    reason, and the test is skipped. Without a finding the test is skipped when targets could not
    be settled or rows came back without a target, and passes otherwise. Every result counts what
    was not assessed and ends with how the pack read the directory.

    .PARAMETER Read
    The result of Get-MtAnssiAdGhostDelegation.

    .PARAMETER ListObject
    The result of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Write-MtAnssiAdGhostDelegationVerdict -Read $read -ListObject $listObject

    Returns $false, $null or $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [object] $ListObject
    )

    $ghost = @($Read.Account | Where-Object { $_.Ghost.Count -gt 0 })
    $names = @($Read.Account.Ghost | ForEach-Object { ([string]$_).ToLowerInvariant() } |
            Sort-Object -Unique).Count
    $open = @(Get-MtAnssiAdGhostOpenText -Read $Read)
    $tail = ((@($open) + (Get-MtAnssiAdGhostNote -Read $Read -ListObject $ListObject) |
            Where-Object { $_ }) -join ' ')

    if ($ghost.Count -gt 0 -and -not $ListObject.Gap) {
        Add-MtTestResultDetail -Result ("$($ghost.Count) accounts delegate to $names service " +
            'principal names that no account of the domain holds. Whoever can write ' +
            'servicePrincipalName on an account can register such a name and then receives the ' +
            "tickets that the delegation allows (SPN-jacking). $tail`n`n" +
            (Format-MtAnssiAdGhostDelegationTable -Account $ghost))
        return $false
    }
    if ($ghost.Count -gt 0 -or $open.Count -gt 0 -or $ListObject.Gap) {
        $list = ''
        if ($ghost.Count -gt 0) {
            $list = "`n`nThese names were not found, but an account that holds one may be hidden:" +
            "`n`n" + (Format-MtAnssiAdGhostDelegationTable -Account $ghost)
        }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($ListObject.Gap) $tail$list".Trim())
        return $null
    }
    Add-MtTestResultDetail -Result (Format-MtAnssiAdGhostPass -Read $Read -Note $tail)
    return $true
}
