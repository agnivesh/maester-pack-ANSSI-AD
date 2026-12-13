function Test-MtAnssiAdTemplatePlace {
    <#
    .SYNOPSIS
    Tells whether an object is where a CA looks for its certificate templates.

    .DESCRIPTION
    The certificateTemplates attribute of an enrollment service gives names only. A CA loads the
    templates directly below CN=Certificate Templates of the PKI container, so an object with a
    published name elsewhere, or in a container below it, is not the published template.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Test-MtAnssiAdTemplatePlace -DistinguishedName $template.DistinguishedName

    Returns $true for a template that a CA can load.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $parent = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,'
    return $DistinguishedName -match "^CN=(?:[^,\\]|\\.)+,$parent"
}
