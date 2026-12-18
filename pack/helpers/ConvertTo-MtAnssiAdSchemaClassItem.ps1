function ConvertTo-MtAnssiAdSchemaClassItem {
    <#
    .SYNOPSIS
    Turns one classSchema row that the pack read into what is needed to judge its containment.

    .DESCRIPTION
    Takes a row of Search-MtAnssiAdLdap with lDAPDisplayName, subClassOf, possSuperiors,
    systemPossSuperiors, objectClassCategory and isDefunct. Returns Name, DistinguishedName,
    Parent (the lower case name of the superclass), Chain ($null: the caller fills it),
    Superior (the lower case names of its own possible superiors) and Instantiable. A defunct
    class and an abstract or auxiliary one (objectClassCategory 2 and 3) cannot have an object,
    so they are not instantiable; a class whose category was not returned is. Defunct says
    whether the class is defunct. Ambiguous is $false: Add-MtAnssiAdSchemaClassItem sets it for a
    name that two classes in use have. Returns nothing for a row without a name.

    .PARAMETER Row
    One classSchema object.

    .EXAMPLE
    ConvertTo-MtAnssiAdSchemaClassItem -Row $row

    Returns the item of the class.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row
    )

    $attribute = $Row.Attribute
    $name = [string]@($attribute['lDAPDisplayName'])[0]
    if (-not $name) { return }
    $category = [string]@($attribute['objectClassCategory'])[0]
    $defunct = [string]@($attribute['isDefunct'])[0] -eq 'TRUE'
    $superior = @($attribute['possSuperiors']) + @($attribute['systemPossSuperiors'])
    return [pscustomobject]@{
        Name              = $name
        DistinguishedName = [string]$Row.DistinguishedName
        Parent            = ([string]@($attribute['subClassOf'])[0]).ToLowerInvariant()
        Chain             = $null
        Superior          = @($superior | Where-Object { $_ } |
                ForEach-Object { ([string]$_).ToLowerInvariant() })
        Defunct           = $defunct
        Ambiguous         = $false
        Instantiable      = -not $defunct -and $category -notin '2', '3'
    }
}
