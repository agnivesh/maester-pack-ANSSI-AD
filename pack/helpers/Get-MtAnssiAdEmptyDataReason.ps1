function Get-MtAnssiAdEmptyDataReason {
    <#
    .SYNOPSIS
    Returns the reason to skip a test when a collection that always holds objects is missing or
    empty.

    .DESCRIPTION
    Some kinds of objects exist in every domain: user accounts (Administrator, krbtgt), computer
    accounts (those of the domain controllers) and domain controller entries. When the domain
    controller returns none of them, the read most likely ran with an account that lacks read
    access, and a test that passed on it would have checked nothing.

    A collection that was not returned at all gets the reason of Get-MtAnssiAdMissingDataReason.
    Otherwise a collection that holds no object, null entries aside, is named in the reason.

    Do not use it for a kind of object that can legitimately be absent, such as trusts: use
    Get-MtAnssiAdMissingDataReason alone for those.

    .PARAMETER State
    The state returned by Get-MtADDomainState. A null state means that every collection is
    missing.

    .PARAMETER Name
    The names of the collections that must hold at least one object, for example Users.

    .EXAMPLE
    Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Users', 'Computers'

    Returns $null when both collections hold an object, otherwise a sentence that names the
    missing or empty ones.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string[]] $Name
    )

    $missing = Get-MtAnssiAdMissingDataReason -State $State -Name $Name
    if ($missing) {
        return $missing
    }

    $empty = [System.Collections.Generic.List[string]]::new()
    foreach ($collection in $Name) {
        # Stop at the first object: a collection can hold hundreds of thousands of accounts.
        $hasObject = $false
        foreach ($item in $State.$collection) {
            if ($null -ne $item) {
                $hasObject = $true
                break
            }
        }
        if (-not $hasObject) {
            $empty.Add($collection)
        }
    }
    if ($empty.Count -eq 0) {
        return $null
    }

    return "No $($empty -join ', ') returned by the domain controller. A domain always holds " +
    'them: the account that ran the test may lack read access.'
}
