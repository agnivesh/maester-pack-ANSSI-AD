function Get-MtAnssiAdHiddenGroupDn {
    <#
    .SYNOPSIS
    Names the objects that may be groups of the domain, but whose nesting was not judged.

    .DESCRIPTION
    Returns the distinguished names, each once, of:

    - the objects that hide their class;
    - the groups that the memberOf attribute of a group read names, when they belong to the same
      domain and the search did not return them. An object that holds members is a group, so it
      hides its class and its members, or the search could not see it at all.

    Groups of other domains, which a global catalog server lists in memberOf too, are left out:
    the check judges the groups of one domain.

    .PARAMETER Row
    Every row of the search, as Search-MtAnssiAdLdap returns them with memberOf.

    .PARAMETER Group
    The rows that are groups.

    .PARAMETER Hidden
    The rows that hide their class.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdHiddenGroupDn -Row $rows -Group $groups -Hidden $hidden -DomainDn 'DC=x'

    Returns nothing when every group of the domain was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Hidden,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($item in $Row) { $null = $seen.Add([string]$item.DistinguishedName) }
    foreach ($item in $Hidden) { [string]$item.DistinguishedName }

    $domain = Get-MtAnssiAdDnDomain -DistinguishedName $DomainDn
    foreach ($item in $Group) {
        foreach ($holder in $item.Attribute['memberOf']) {
            if ($holder -and $seen.Add($holder) -and
                (Get-MtAnssiAdDnDomain -DistinguishedName $holder) -eq $domain) { $holder }
        }
    }
}
