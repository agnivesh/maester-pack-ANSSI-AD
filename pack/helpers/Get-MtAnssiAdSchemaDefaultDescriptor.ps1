function Get-MtAnssiAdSchemaDefaultDescriptor {
    <#
    .SYNOPSIS
    Returns the default security descriptors of the classes that ANSSI-AD-088 compares, for one
    schema version, or nothing when Microsoft does not document that version.

    .DESCRIPTION
    ANSSI asks to compare the defaultSecurityDescriptor of the classes User, Group, Computer and
    Group-Policy-Container with the value of a freshly installed Active Directory. Microsoft's
    schema reference (Microsoft Learn, Active Directory Schema, one page per class) gives them
    for Windows 2000 Server to Windows Server 2012, and no later release. The version of the
    schema (the objectVersion attribute of the schema, Microsoft Learn, "Find the current Active
    Directory schema version") maps to the release: 13 Windows 2000, 30 Windows Server 2003, 31
    Windows Server 2003 R2, 44 Windows Server 2008, 47 Windows Server 2008 R2 and 56 Windows
    Server 2012. A version that is not one of these has no documented default: the function
    returns nothing, and no value is guessed for it.

    Returns a hashtable from the lDAPDisplayName of each class to its SDDL.

    .PARAMETER SchemaVersion
    The objectVersion of the schema.

    .EXAMPLE
    Get-MtAnssiAdSchemaDefaultDescriptor -SchemaVersion 56

    Returns the descriptors of Windows Server 2012.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [int] $SchemaVersion
    )

    $release = @{ 13 = 0; 30 = 1; 31 = 1; 44 = 2; 47 = 2; 56 = 2 }[$SchemaVersion]
    if ($null -eq $release) { return $null }
    $table = @{
        user                 = Get-MtAnssiAdSchemaDefaultUserDescriptor
        computer             = Get-MtAnssiAdSchemaDefaultComputerDescriptor
        group                = @{
            Windows2000 = (
                'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
                '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)' +
                '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
                '(OA;;CR;ab721a55-1e2f-11d0-9819-00aa0040529b;;AU)'
            )
            Windows2003 = (
                'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
                '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)' +
                '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
                '(OA;;CR;ab721a55-1e2f-11d0-9819-00aa0040529b;;AU)' +
                '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)'
            )
        }
        groupPolicyContainer = @{
            Windows2000 = (
                'D:P(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;DA)' +
                '(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;EA)' +
                '(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;CO)' +
                '(A;CI;RPWPCCDCLCLORCWOWDSDDTSW;;;SY)(A;CI;RPLCLORC;;;AU)' +
                '(OA;CI;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;AU)'
            )
            Windows2003 = (
                'D:P(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;DA)' +
                '(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;EA)' +
                '(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;CO)' +
                '(A;CI;RPWPCCDCLCLORCWOWDSDDTSW;;;SY)(A;CI;RPLCLORC;;;AU)' +
                '(OA;CI;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;AU)' +
                '(A;CI;LCRPLORC;;;ED)'
            )
        }
    }
    $order = 'Windows2000', 'Windows2003', 'Windows2008'
    $result = @{}
    foreach ($class in $table.Keys) {
        $name = @($order[0..$release] | Where-Object { $table[$class].ContainsKey($_) })[-1]
        $result[$class] = $table[$class][$name]
    }
    return $result
}
