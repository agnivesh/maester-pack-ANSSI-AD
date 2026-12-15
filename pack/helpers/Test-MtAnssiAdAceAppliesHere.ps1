function Test-MtAnssiAdAceAppliesHere {
    <#
    .SYNOPSIS
    Tells whether an ACE and rule apply directly to the object itself.

    .DESCRIPTION
    An inherit-only ACE never applies to the object that carries it. Otherwise the rule applies to
    the object when the rule has no class filter or its classes overlap the object's classes.

    .PARAMETER Ace
    The access control entry.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Test-MtAnssiAdAceAppliesHere -Ace $ace -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns $false when the ACE is inherit-only.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [object] $Rule,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    return -not $Ace.InheritOnly -and ($null -eq $Rule.Class -or $Rule.Class.Overlaps($ObjectClass))
}
