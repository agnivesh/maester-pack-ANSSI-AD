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
    schema, is below the forest root domain. A container of another domain that is only named
    Configuration belongs to that domain, so the partition is compared by its full name.

    .PARAMETER Row
    Every row of the search, as Search-MtAnssiAdLdap returns them with memberOf.

    .PARAMETER Group
    The rows that are groups.

    .PARAMETER Hidden
    The rows that hide their class.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ConfigurationDn
    The distinguished name of the configuration partition. When it is empty, its objects count as
    objects of the domain.

    .EXAMPLE
    Get-MtAnssiAdHiddenGroupDn -Row $rows -Group $groups -Hidden $hidden -DomainDn 'DC=x' `
        -ConfigurationDn 'CN=Configuration,DC=x'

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
        [string] $DomainDn,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $ConfigurationDn
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($item in $Row) { $null = $seen.Add([string]$item.DistinguishedName) }
    foreach ($item in $Hidden) { [string]$item.DistinguishedName }

    $other = @("DC=[^,]+,$([regex]::Escape($DomainDn))"; [regex]::Escape($ConfigurationDn)) -ne ''
    $other = $other -join '|'
    $otherContext = "(?i)(?:^|(?<=[^\\](?:\\\\)*),)(?:$other)$"
    foreach ($item in $Group) {
        foreach ($holder in $item.Attribute['memberOf']) {
            if ($seen.Add($holder) -and $holder -notmatch $otherContext -and
                (Test-MtAnssiAdDnBelow -DistinguishedName $holder -ContainerDn $DomainDn)) {
                $holder
            }
        }
    }
}
