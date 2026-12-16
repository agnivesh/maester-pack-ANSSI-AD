function Test-MtAnssiAdDeniedBelow {
    <#
    .SYNOPSIS
    Tells whether inheriting deny entries cancel an allow entry on every reached class below.

    .DESCRIPTION
    When the allow entry specifies a class-root ObjectType matching WriteRoot, checks only that
    class below. When it specifies an InheritedObjectType GUID, checks inheriting deny entries for
    all classes or that GUID. When InheritedObjectType is empty, checks each carried descendant
    class reached by the rule (Get-MtAnssiAdRuleTargetGuid) so a deny scoped to the rule's target
    classes cancels the grant without cancelling rights on unrelated classes.

    .PARAMETER Ace
    The allow entry.

    .PARAMETER Deny
    The deny entries before it in the DACL.

    .PARAMETER Rule
    The row of Get-MtAnssiAdAceRule that the allow entry matches.

    .PARAMETER ObjectClass
    Every class of the object that carries the entries.

    .PARAMETER WriteRoot
    The result of Get-MtAnssiAdWriteRoot for the allow entry.

    .PARAMETER AttributeGuid
    The attribute the matched rule checks, when the allow entry is on its property set. Empty
    otherwise (see Test-MtAnssiAdDenied).

    .EXAMPLE
    Test-MtAnssiAdDeniedBelow -Ace $ace -Deny $deny -Rule $row -ObjectClass $class -WriteRoot $guid

    Returns $true when inheriting deny entries cancel the allow entry on all reached classes below.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Ace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Deny,
        [Parameter(Mandatory)] [object] $Rule,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ObjectClass,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $WriteRoot,
        [AllowEmptyString()] [string] $AttributeGuid = ''
    )

    $targets = @($Ace.InheritedObjectType)
    if ($Ace.ObjectType -and $Ace.ObjectType -eq $WriteRoot) {
        $targets = @($WriteRoot)
    }
    elseif (-not $Ace.InheritedObjectType) {
        $reached = @(Get-MtAnssiAdRuleTargetGuid -Rule $Rule -ObjectClass $ObjectClass)
        if ($reached.Count -gt 0) { $targets = $reached }
    }
    foreach ($guid in $targets) {
        $below = @($Deny | Where-Object {
                $_.Inherits -and $_.InheritedObjectType -in @('', $guid) })
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $Ace -Deny $below -Bit $Rule.Mask `
                    -ClassGuid $guid -AttributeGuid $AttributeGuid)) { return $false }
    }
    return $true
}
