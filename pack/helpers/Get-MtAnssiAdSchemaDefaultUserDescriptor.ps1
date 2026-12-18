function Get-MtAnssiAdSchemaDefaultUserDescriptor {
    <#
    .SYNOPSIS
    Returns the default security descriptors of the User class that Microsoft documents.

    .DESCRIPTION
    The defaultSecurityDescriptor of the class User, in SDDL, for each Windows Server release
    whose schema reference page documents it (Microsoft Learn, Active Directory Schema, User class,
    https://learn.microsoft.com/windows/win32/adschema/c-user). The pages cover Windows 2000
    Server to Windows Server 2012. Returns a hashtable from Windows2000, Windows2003 and
    Windows2008 to the SDDL; a release that has the value of an earlier one is not repeated.
    Windows Server 2003 R2 has the value of Windows Server 2003, and Windows Server 2008 R2 and
    2012 that of Windows Server 2008. For a later release nothing is documented.

    .EXAMPLE
    Get-MtAnssiAdSchemaDefaultUserDescriptor

    Returns the documented descriptors of the class.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        Windows2000 = (
            'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a54-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a56-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B2-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B3-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RP;037088f8-0ae1-11d2-b422-00a0c968f939;;RS)' +
            '(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;;RS)' +
            '(OA;;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;;RS)(A;;RC;;;AU)' +
            '(OA;;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;;AU)' +
            '(OA;;RP;77B5B886-944A-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;E45795B3-9455-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;e48d0154-bcf8-11d1-8702-00c04fb96050;;AU)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)' +
            '(OA;;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;;RS)' +
            '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)'
        )
        Windows2003 = (
            'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a54-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a56-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B2-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B3-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RP;037088f8-0ae1-11d2-b422-00a0c968f939;;RS)' +
            '(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;;RS)' +
            '(OA;;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;;RS)(A;;RC;;;AU)' +
            '(OA;;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;;AU)' +
            '(OA;;RP;77B5B886-944A-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;E45795B3-9455-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;e48d0154-bcf8-11d1-8702-00c04fb96050;;AU)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)' +
            '(OA;;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;;RS)' +
            '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
            '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)(OA;;WPRP;' +
            '6db69a1c-9422-11d1-aebd-0000f80367c1;;S-1-5-32-561)'
        )
        Windows2008 = (
            'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a54-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;CR;ab721a56-1e2f-11d0-9819-00aa0040529b;;PS)' +
            '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B2-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RPWP;E45795B3-9455-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;RP;037088f8-0ae1-11d2-b422-00a0c968f939;;RS)' +
            '(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;;RS)' +
            '(OA;;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;;RS)(A;;RC;;;AU)' +
            '(OA;;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;;AU)' +
            '(OA;;RP;77B5B886-944A-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;E45795B3-9455-11d1-AEBD-0000F80367C1;;AU)' +
            '(OA;;RP;e48d0154-bcf8-11d1-8702-00c04fb96050;;AU)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)' +
            '(OA;;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;;RS)' +
            '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
            '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)(OA;;WPRP;' +
            '6db69a1c-9422-11d1-aebd-0000f80367c1;;S-1-5-32-561)(OA;;WPRP;' +
            '5805bc62-bdc9-4428-a5e2-856a0f4c185e;;S-1-5-32-561)'
        )
    }
}
