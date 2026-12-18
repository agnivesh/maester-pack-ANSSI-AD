function Get-MtAnssiAdOidObjectProblem {
    <#
    .SYNOPSIS
    Says why an OID object cannot be judged for a link to a group, or returns an empty string.

    .DESCRIPTION
    An object is not judged when its class was not returned, when its policy OID
    (msPKI-Cert-Template-OID) was not returned, or when its link is not a distinguished name,
    since a link may be hidden then. The container CN=OID is an object of the same class but no
    policy: it is judged when it returned its class and has no link, even without a policy OID.

    .PARAMETER OidObject
    The object, with ObjectClass, DistinguishedName and Attribute.

    .PARAMETER ContainerDn
    The distinguished name of the OID container, compared without regard to case.

    .EXAMPLE
    Get-MtAnssiAdOidObjectProblem -OidObject $item -ContainerDn 'CN=OID,CN=x'

    Returns the reason, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $OidObject,

        [string] $ContainerDn = ''
    )

    $attribute = $OidObject.Attribute ?? @{}
    $oid = [string]@($attribute['msPKI-Cert-Template-OID'])[0]
    $target = @($attribute['msDS-OIDToGroupLink'] | Where-Object { $_ })
    $isContainer = $target.Count -eq 0 -and $OidObject.DistinguishedName -ieq $ContainerDn
    if (@($OidObject.ObjectClass).Count -eq 0) {
        return 'The class of the object was not returned, so a link cannot be excluded.'
    }
    if (-not $oid -and -not $isContainer) {
        return 'Its policy OID (msPKI-Cert-Template-OID) was not returned, so a link cannot ' +
        'be matched to a template or excluded.'
    }
    if (@($target | Where-Object { $_ -notmatch '^(CN|OU|DC)=.' }).Count -gt 0) {
        return 'The link is not a distinguished name that can be read.'
    }
    return ''
}
