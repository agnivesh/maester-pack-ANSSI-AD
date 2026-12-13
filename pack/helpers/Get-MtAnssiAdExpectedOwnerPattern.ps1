function Get-MtAnssiAdExpectedOwnerPattern {
    <#
    .SYNOPSIS
    Returns the regular expression of the owners that ANSSI expects.

    .DESCRIPTION
    ANSSI expects Domain Admins (the domain SID followed by 512), Enterprise Admins (the SID of
    the forest root domain followed by 519), Administrators (S-1-5-32-544) or SYSTEM (S-1-5-18).
    When the SID of the forest root domain is not known, RID 519 of any domain matches: the
    caller counts such an owner as not assessed (Get-MtAnssiAdUnreadOwner).

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER ForestRootSid
    The SID of the forest root domain, or empty when it is not known.

    .EXAMPLE
    $ownerSid -match (Get-MtAnssiAdExpectedOwnerPattern -DomainSid $sid -ForestRootSid $rootSid)

    Tells whether the owner is one of the four.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ForestRootSid
    )

    $rootSid = 'S-1-5-21-\d+-\d+-\d+'
    if ($ForestRootSid) { $rootSid = [regex]::Escape($ForestRootSid) }
    return "^($([regex]::Escape($DomainSid))-512|$rootSid-519|S-1-5-32-544|S-1-5-18)$"
}
