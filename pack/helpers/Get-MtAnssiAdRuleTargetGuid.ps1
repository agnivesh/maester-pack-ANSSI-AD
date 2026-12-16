function Get-MtAnssiAdRuleTargetGuid {
    <#
    .SYNOPSIS
    Returns the schemaIDGUIDs of the carried descendant classes that a rule can reach.

    .DESCRIPTION
    Resolves the classes that an object passes ACEs on to (Get-MtAnssiAdCarriedClass) and filters
    them by the rule's Class set when present, including classes derived from user when user is
    reached. Returns the schemaIDGUID of each reached class, or an empty array when none apply.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Get-MtAnssiAdRuleTargetGuid -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns the schemaIDGUIDs of the carried classes that the rule reaches on a domain root.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Rule,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $carried = @(Get-MtAnssiAdCarriedClass -ObjectClass $ObjectClass)
    if ($carried.Count -eq 0) { return @() }

    $reached = $carried
    if ($null -ne $Rule.Class) {
        $reached = @($carried | Where-Object { $Rule.Class.Contains($_) })
        # A right on users or computers also matters on the classes derived from them. An
        # organizational unit is carried too, but it is not derived from user, so it is reached
        # only when the rule names it.
        if ('user' -in $reached) {
            $reached = @($carried | Where-Object {
                    $_ -notin 'group', 'groupPolicyContainer', 'organizationalUnit' -or
                    $_ -in $reached })
        }
    }
    if ($reached.Count -eq 0) { return @() }
    return @($reached | ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ })
}
