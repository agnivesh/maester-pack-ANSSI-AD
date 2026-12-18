function Get-MtAnssiAdClassSet {
    <#
    .SYNOPSIS
    Builds the case-insensitive set of classes that a rule row is limited to.

    .DESCRIPTION
    Returns a HashSet of the names, compared without regard to case, as the Class property of the
    rows of Get-MtAnssiAdAceRule is. Returns $null for no name: a row without classes fits every
    class. The set is returned as one object, not enumerated.

    .PARAMETER Name
    The class names.

    .EXAMPLE
    Get-MtAnssiAdClassSet -Name 'container', 'organizationalunit'

    Returns the set.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]], [object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Name
    )

    $list = @($Name | Where-Object { $_ })
    if ($list.Count -eq 0) { return $null }
    $set = [System.Collections.Generic.HashSet[string]]::new([string[]]$list,
        [System.StringComparer]::OrdinalIgnoreCase)
    return , $set
}
