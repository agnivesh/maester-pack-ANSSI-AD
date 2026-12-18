function Read-MtAnssiAdDmsaSchema {
    <#
    .SYNOPSIS
    Reads from the schema what is needed to judge who can create or control a dMSA.

    .DESCRIPTION
    Reads the classes and attributes of the schema (Read-MtAnssiAdObject, as the identity running
    Maester) and returns Reason, Present, Parent, ClassGuid, LinkGuid, StateGuid, Gap and Note.

    Present is false when the schema has no class msDS-DelegatedManagedServiceAccount (it comes
    with a Windows Server 2025 schema), which proves that nothing can be created. It is not
    said when an object of the schema hides its class, since it could be that class: Reason says
    so. Parent (Get-MtAnssiAdDmsaParent) names the classes whose objects can hold a dMSA.
    ClassGuid is the schemaIDGUID of the class, needed to tell a right to create it from another;
    without it Reason says why. LinkGuid and StateGuid are those of
    msDS-ManagedAccountPrecededByLink and msDS-DelegatedMSAState, empty when the schema lacks
    the attribute, and Gap then says that writing it is not judged.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    $schema = Read-MtAnssiAdDmsaSchema -State $adState

    Returns the places a dMSA can be created in $schema.Parent.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $State
    )

    $result = [pscustomobject]@{
        Reason = ''; Present = $false; Parent = @(); ClassGuid = ''; LinkGuid = ''
        StateGuid = ''; Gap = @(); Note = ''
    }
    $read = Read-MtAnssiAdObject -State $State -Subject 'classes and attributes of the schema' `
        -SearchBase ([string]$State.RootDSE.SchemaNamingContext) `
        -Class 'classSchema', 'attributeSchema' -RequireRow -BinaryAttribute 'schemaIDGUID' `
        -Attribute 'lDAPDisplayName', 'objectClass', 'subClassOf', 'possSuperiors',
    'systemPossSuperiors', 'objectClassCategory', 'isDefunct'
    if ($read.Reason) {
        $result.Reason = $read.Reason
        return $result
    }
    $result.Note = $read.Note
    $classRow = @($read.Row |
            Where-Object { @($_.Attribute['objectClass']) -contains 'classSchema' })
    $parent = Get-MtAnssiAdDmsaParent -Model (ConvertTo-MtAnssiAdSchemaClassModel `
            -SchemaClass $classRow)
    $name = $classRow | ForEach-Object { [string]@($_.Attribute['lDAPDisplayName'])[0] }
    $unnamed = @($name | Where-Object { -not $_ }).Count
    $result.Reason = Get-MtAnssiAdDmsaSchemaReason -Status $parent.Status `
        -Hidden $read.Hidden.Count -Unnamed $unnamed
    if ($result.Reason -or $parent.Status -eq 'Absent') { return $result }

    $result.Present = $true
    $result.Parent = $parent.Parent
    $result.ClassGuid = Get-MtAnssiAdSchemaGuid -Row $classRow `
        -Name 'msDS-DelegatedManagedServiceAccount'
    if (-not $result.ClassGuid) {
        $result.Reason = 'The schemaIDGUID of msDS-DelegatedManagedServiceAccount was not ' +
        'returned, so a right to create it cannot be told from another.'
        return $result
    }
    $attribute = Get-MtAnssiAdDmsaAttributeGuid -Row $read.Row
    $result.LinkGuid = $attribute.LinkGuid
    $result.StateGuid = $attribute.StateGuid
    $result.Gap = $attribute.Gap
    return $result
}
