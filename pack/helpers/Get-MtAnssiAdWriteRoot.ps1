function Get-MtAnssiAdWriteRoot {
    <#
    .SYNOPSIS
    Returns the class GUID under which an entry that allows writing covers every property.

    .DESCRIPTION
    A property write whose object type is the class of the object covers all its properties
    (MS-ADTS 5.1.3.3.3). On an object that passes entries on (Get-MtAnssiAdCarriedClass), the
    class of the objects below counts in the same way when they inherit the entry. Returns the
    object type of the entry in that case, and otherwise the GUID of the object's own class.

    .PARAMETER Ace
    The entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER ObjectClass
    The values of objectClass of the object, the most specific last.

    .EXAMPLE
    Get-MtAnssiAdWriteRoot -Ace $ace -ObjectClass 'top', 'domainDNS'

    Returns the GUID of group for an inherited entry on the class group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $type = [string]$Ace.ObjectType
    if ($type -and $Ace.Inherits -and $Ace.InheritedObjectType -in @('', $type)) {
        foreach ($class in Get-MtAnssiAdCarriedClass -ObjectClass $ObjectClass) {
            if ((Get-MtAnssiAdClassGuid -ObjectClass $class) -eq $type) { return $type }
        }
    }
    if ($Ace.InheritOnly) { return '' }
    return Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass
}
