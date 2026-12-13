function Get-MtAnssiAdClassProblem {
    <#
    .SYNOPSIS
    Says why the class of an object keeps its permissions from being judged, if it does.

    .DESCRIPTION
    Some rights matter only on some classes, so an object whose objectClass was not returned
    cannot be judged. Neither can an object of a class whose schemaIDGUID is not known here
    (Get-MtAnssiAdClassGuid) when its DACL allows writing a property of some object type: that
    object type may be the class itself, and the entry then grants writing every property
    (MS-ADTS 5.1.3.3.3). An object type that is an attribute of Get-MtAnssiAdAceRule or a
    property set (Get-MtAnssiAdPropertySetGuid) is not a class and does not count, nor do deny
    entries and entries for children only. The other entries of the DACL can still be judged.

    Returns a sentence, or nothing when the object can be judged.

    .PARAMETER ObjectClass
    The values of objectClass; empty when they were not returned.

    .PARAMETER Ace
    The DACL entries of the object, from Get-MtAnssiAdSecurityDescriptorAce.

    .EXAMPLE
    Get-MtAnssiAdClassProblem -ObjectClass $object.ObjectClass -Ace $ace

    Returns nothing for a user.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    if (@($ObjectClass).Count -eq 0) {
        return 'The objectClass was not returned: the rights that depend on the class of the ' +
        'object cannot be judged.'
    }
    if (Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass) { return }

    $certain = @('') + @((Get-MtAnssiAdAceRule).ObjectType) + @(Get-MtAnssiAdPropertySetGuid)
    $write = @($Ace | Where-Object {
            $_.Type -eq 'Allow' -and -not $_.InheritOnly -and $_.ObjectType -notin $certain -and
            ($_.Mask -band 0x20) -ne 0
        })
    if ($write.Count -gt 0) {
        return "The class $($ObjectClass[-1]) is not known to the pack: an entry that allows " +
        'writing a property may allow writing all of them.'
    }
}
