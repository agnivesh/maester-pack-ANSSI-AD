function Test-MtAnssiAdDenied {
    <#
    .SYNOPSIS
    Tells whether earlier deny entries take away the right that an allow entry gives.

    .DESCRIPTION
    An allow entry can give a right in two places, and the right is gone only when it is denied in
    each of them (Get-MtAnssiAdCancellingDeny), by one deny entry or by two:

    - on the object itself, unless the right only matters below. Every deny entry that applies
      to the object counts.
    - on the objects below, when a partition root, an organizational unit or a container passes
      the allow entry on. Only a deny entry that these objects inherit too counts, for every
      class or for the class that the allow entry names. One whose object type is the class of
      the root does not: it says nothing about the properties of the objects below.

    Otherwise whoever can change the permissions of a root could hide a right on everything below
    it behind a deny entry that does not reach that far.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries before it in the DACL, those for the objects below only included.

    .PARAMETER Rule
    The row of Get-MtAnssiAdAceRule that the allow entry matches.

    .PARAMETER ObjectClass
    Every class of the object that carries the entries.

    .PARAMETER WriteRoot
    The result of Get-MtAnssiAdWriteRoot for the allow entry.

    .EXAMPLE
    Test-MtAnssiAdDenied -Ace $ace -Deny $deny -Rule $row -ObjectClass $class -WriteRoot $guid

    Returns $false for an inherited entry when the only deny entry stays on the domain root.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Ace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ObjectClass,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $WriteRoot
    )

    $own = Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass
    $isHere = $WriteRoot -eq $own -and
    (Test-MtAnssiAdAceAppliesHere -Ace $Ace -Rule $Rule -ObjectClass $ObjectClass)
    $isBelow = $Ace.Inherits -and @($ObjectClass)[-1] -in 'domainDNS', 'organizationalUnit',
    'configuration', 'dMD', 'container', 'builtinDomain'
    # When the allow entry is on the property set of the rule's attribute, a deny on that
    # attribute cancels it for this rule (Get-MtAnssiAdCancellingDeny).
    $attributeGuid = ''
    if ($Rule.Mask -eq 0x20 -and $Ace.ObjectType -and
        (Get-MtAnssiAdAttributeSet -AttributeGuid ([string]$Rule.ObjectType)) -eq
        [string]$Ace.ObjectType) {
        $attributeGuid = [string]$Rule.ObjectType
    }

    if ($isHere) {
        $here = @($Deny | Where-Object { -not $_.InheritOnly })
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $Ace -Deny $here -Bit $Rule.Mask `
                    -ClassGuid $own -AttributeGuid $attributeGuid)) { return $false }
    }
    if (-not $isBelow) { return $isHere }
    return Test-MtAnssiAdDeniedBelow -Ace $Ace -Deny $Deny -Rule $Rule `
        -ObjectClass $ObjectClass -WriteRoot $WriteRoot -AttributeGuid $attributeGuid
}
