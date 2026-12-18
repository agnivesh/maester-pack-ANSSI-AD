function Get-MtAnssiAdSpnAliasVariant {
    <#
    .SYNOPSIS
    Writes the name of the HOST alias of a delegation target in one of the forms that are doubtful.

    .DESCRIPTION
    Returns the alias without the port and instance (alias/host), or with Dotted the alias with
    the same port and instance and a dot after the host. Returns nothing when the target has no
    alias or no host, and, without Dotted, when it has no port and no instance (the name is then
    the one that settles the matter, not a doubtful one).

    .PARAMETER Alias
    The alias of the class of the target (Get-MtAnssiAdSpnAlias), or an empty string.

    .PARAMETER HostPart
    The host of the target, in lower case and without a trailing dot.

    .PARAMETER Rest
    What follows the class and the slash, without a trailing dot after the host.

    .PARAMETER Dotted
    Return the form with a dot after the host.

    .EXAMPLE
    Get-MtAnssiAdSpnAliasVariant -Alias host -HostPart 'a.contoso.com' -Rest 'a.contoso.com:445'

    Returns host/a.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Alias,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $HostPart,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Rest,
        [switch] $Dotted
    )

    if (-not $Alias -or -not $HostPart) { return @() }
    if ($Dotted) { return @("$Alias/" + ($Rest -replace '^([^:/]+)', '$1.')) }
    if ($Rest -ne $HostPart) { return @("$Alias/$HostPart") }
    return @()
}
