function Get-MtAnssiAdSchemaClassChain {
    <#
    .SYNOPSIS
    Returns the names of a schema class and of its superclasses, up to top.

    .DESCRIPTION
    Follows subClassOf from the class to top, which is its own superclass. Returns $null when the
    chain cannot be told: a class of the chain is not in the table, has no subClassOf, or the
    chain loops. The possible superiors of a class are those of this chain (Microsoft,
    "Characteristics of Object Classes"), so a caller must not judge a class whose chain is
    unknown.

    .PARAMETER Class
    A hashtable of the classes by lower case name, each with a Parent (the lower case name of its
    superclass, empty when subClassOf was not returned).

    .PARAMETER Name
    The lower case name of the class.

    .EXAMPLE
    Get-MtAnssiAdSchemaClassChain -Class $table -Name 'computer'

    Returns 'computer', 'user', 'organizationalperson', 'person', 'top'.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Class,

        [Parameter(Mandatory)]
        [string] $Name
    )

    $chain = [System.Collections.Generic.List[string]]::new()
    $current = $Name
    while ($Class.ContainsKey($current) -and -not $chain.Contains($current)) {
        if ($Class[$current].Ambiguous) { return $null }
        $chain.Add($current)
        $parent = $Class[$current].Parent
        if ($parent -eq $current) { return , $chain.ToArray() }
        $current = $parent
    }
    return $null
}
