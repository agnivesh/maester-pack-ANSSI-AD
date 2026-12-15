function Test-MtAnssiAdRuleClass {
    <#
    .SYNOPSIS
    Tells whether an entry gives the right of a rule on the object or on objects below it.

    .DESCRIPTION
    A rule without classes fits every object. Otherwise the right matters on an object of one of
    the classes, or on one that passes the entry on to such objects (Get-MtAnssiAdCarriedClass).
    The entry must then reach them: be inherited by more than the direct children (Inherits), and
    by every class or by one of those of the rule. The classes derived from user and computer
    count as these.

    .PARAMETER Ace
    The entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Test-MtAnssiAdRuleClass -Ace $ace -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns $true for an entry on group members that the groups of the domain inherit.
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

    if (Test-MtAnssiAdAceAppliesHere -Ace $Ace -Rule $Rule -ObjectClass $ObjectClass) {
        return $true
    }
    if (-not $Ace.Inherits) { return $false }

    $carried = @(Get-MtAnssiAdCarriedClass -ObjectClass $ObjectClass)
    $reached = $carried
    if ($null -ne $Rule.Class) {
        $reached = @($carried | Where-Object { $Rule.Class.Contains($_) })
        # A right on users or computers also matters on the classes derived from them.
        if ('user' -in $reached) {
            $reached = @($carried | Where-Object {
                    $_ -notin 'group', 'groupPolicyContainer' -or $_ -in $reached })
        }
    }
    if ($reached.Count -eq 0) { return $false }
    $guid = @($reached | ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ })
    return $Ace.InheritedObjectType -in (@('') + $guid)
}
