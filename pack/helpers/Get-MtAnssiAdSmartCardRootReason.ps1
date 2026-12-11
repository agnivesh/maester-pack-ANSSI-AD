function Get-MtAnssiAdSmartCardRootReason {
    <#
    .SYNOPSIS
    Returns the reason to skip ANSSI-AD-074 after the read of the domain root, or nothing.

    .DESCRIPTION
    ANSSI-AD-074 reads msDS-Behavior-Version and msDS-ExpirePasswordsOnSmartCardOnlyAccounts
    from the domain root. The test cannot judge the domain when the read returned no entry (a
    domain always has a root: the identity may lack read access), when the functional level was
    not read or is not a number, or when the level is below Windows Server 2016 (7), where the
    attribute takes no effect.

    .PARAMETER Row
    The entries returned by Search-MtAnssiAdLdap for the domain root.

    .PARAMETER Context
    The context returned by Get-MtAnssiAdReadContext.

    .EXAMPLE
    Get-MtAnssiAdSmartCardRootReason -Row $rows -Context $context

    Returns $null when the domain can be judged, otherwise the sentence to skip with.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Context
    )

    if ($Row.Count -eq 0) {
        return "The domain root was not assessed: the pack, reading as $($Context.SafeIdentity), " +
        'received no entry. A domain always has one: the identity may lack read access.'
    }

    $level = 0
    $text = [string]@($Row[0].Attribute['msDS-Behavior-Version'])[0]
    if (-not [int]::TryParse($text, [ref]$level)) {
        return 'The functional level of the domain was not read (msDS-Behavior-Version), so ' +
        'the test cannot tell whether the attribute takes effect.'
    }
    if ($level -lt 7) {
        return "The domain functional level is $level, below Windows Server 2016 (level 7), " +
        'the level from which msDS-ExpirePasswordsOnSmartCardOnlyAccounts takes effect. See ' +
        'ANSSI-AD-017.'
    }
    return $null
}
