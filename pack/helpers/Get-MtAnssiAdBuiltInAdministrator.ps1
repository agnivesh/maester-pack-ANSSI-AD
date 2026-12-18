function Get-MtAnssiAdBuiltInAdministrator {
    <#
    .SYNOPSIS
    Finds the built-in administrator of the domain among the collected users.

    .DESCRIPTION
    The account is the one whose SID is the domain SID followed by 500, whatever its name. Returns
    the matching users, none when the SID of the domain is not known or no user has that SID.

    .PARAMETER Domain
    The Domain property of the state returned by Get-MtADDomainState.

    .PARAMETER User
    The Users property of that state.

    .EXAMPLE
    Get-MtAnssiAdBuiltInAdministrator -Domain $adState.Domain -User $adState.Users

    Returns the user whose relative identifier is 500.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Domain,
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $User
    )

    $domainSid = Get-MtAnssiAdDomainSid -Domain $Domain
    if (-not $domainSid) { return @() }
    return @($User | Where-Object {
            (ConvertFrom-MtAnssiAdSidValue -Value $_.Sid) -ceq "$domainSid-500" })
}
