function Test-MtAnssiAdDnInDomain {
    <#
    .SYNOPSIS
    Tells whether an object is in a domain, from its distinguished name.

    .DESCRIPTION
    The name of a child domain ends with the name of its parent, so the end of a distinguished
    name is not enough: the object is in the domain when the component just before the domain's
    name is not a DC= component, or when it is the domain root itself. A DC= component further
    down, such as a DNS zone below CN=System, belongs to an object. Names are compared without
    regard to case; a comma separates two components unless a backslash escapes it (RFC 4514).

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Test-MtAnssiAdDnInDomain -DistinguishedName 'CN=a,DC=child,DC=x' -DomainDn 'DC=x'

    Returns $false: the object is in the child domain.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    if ($DistinguishedName -eq $DomainDn) { return $true }
    if (-not (Test-MtAnssiAdDnBelow -DistinguishedName $DistinguishedName `
                -ContainerDn $DomainDn)) { return $false }
    $length = $DistinguishedName.Length - $DomainDn.Length - 1
    $before = $DistinguishedName.Substring(0, $length)
    return [regex]::Split($before, '(?<=(?:^|[^\\])(?:\\\\)*),')[-1] -notlike 'DC=*'
}
