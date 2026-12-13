function Test-MtAnssiAdDnBelow {
    <#
    .SYNOPSIS
    Tells whether an object is below a container, from its distinguished name.

    .DESCRIPTION
    The name must end with a comma and the name of the container, and that comma must separate
    two components: in CN=a\,CN=System,DC=x the first comma belongs to the name 'a,CN=System', so
    the object is not below CN=System (RFC 4514; a comma after an even number of backslashes
    still separates). The container itself is not below itself. Case is ignored.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER ContainerDn
    The whole distinguished name of the container.

    .EXAMPLE
    Test-MtAnssiAdDnBelow -DistinguishedName 'CN=a,CN=System,DC=x' -ContainerDn 'CN=System,DC=x'

    Returns $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $ContainerDn
    )

    $pattern = '(?<=[^\\](?:\\\\)*),' + [regex]::Escape($ContainerDn) + '$'
    return $DistinguishedName -match $pattern
}
