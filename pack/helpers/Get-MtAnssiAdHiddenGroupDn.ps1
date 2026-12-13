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

    Objects of other naming contexts, which memberOf can name too, are left out: the search reads
    the domain alone. Their names can end with that of the domain: a child domain and the DNS
    partitions add a DC component in front of it, and the configuration partition, which holds the
    schema, is CN=Configuration of the forest root domain.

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

    $suffix = [regex]::Escape($DomainDn) + '$'
    $otherContext = "(?i)(?:^|(?<=[^\\](?:\\\\)*),)(?:DC=[^,]+|CN=Configuration),$suffix"
    foreach ($item in $Group) {
        foreach ($holder in $item.Attribute['memberOf']) {
            if ($seen.Add($holder) -and $holder -notmatch $otherContext -and
                (Test-MtAnssiAdDnBelow -DistinguishedName $holder -ContainerDn $DomainDn)) {
                $holder
            }
        }
    }
}
