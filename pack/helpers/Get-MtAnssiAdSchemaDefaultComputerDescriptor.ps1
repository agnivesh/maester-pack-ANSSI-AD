function Get-MtAnssiAdSchemaDefaultComputerDescriptor {
    <#
    .SYNOPSIS
    Returns the default security descriptors of the Computer class that Microsoft documents.

    .DESCRIPTION
    The defaultSecurityDescriptor of the class Computer, in SDDL, for each Windows Server release
    whose schema reference page documents it (Microsoft Learn, Active Directory Schema,
    Computer class, https://learn.microsoft.com/windows/win32/adschema/c-computer). The pages
    cover Windows 2000 Server to Windows Server 2012. Returns a hashtable from Windows2000,
    Windows2003 and Windows2008 to the SDDL; a release that has the value of an earlier one is
    not repeated.
    Windows Server 2003 R2 has the value of Windows Server 2003, and Windows Server 2008 R2 and
    2012 that of Windows Server 2008. For a later release nothing is documented.

    .EXAMPLE
    Get-MtAnssiAdSchemaDefaultComputerDescriptor

    Returns the documented descriptors of the class.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        Windows2000 = (
            'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPCRLCLORCSDDT;;;CO)' +
            '(OA;;WP;4c164200-20c0-11d0-a768-00aa006e0529;;CO)(A;;RPLCLORC;;;AU)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(OA;;CCDC;;;PS)' +
            '(OA;;CCDC;bf967aa8-0de6-11d0-a285-00aa003049e2;;PO)' +
            '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
            '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)' +
            '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;PS)' +
            '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;CO)' +
            '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;CO)'
        )
        Windows2003 = (
            'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)' +
            '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPCRLCLORCSDDT;;;CO)' +
            '(OA;;WP;4c164200-20c0-11d0-a768-00aa006e0529;;CO)(A;;RPLCLORC;;;AU)' +
            '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(A;;CCDC;;;PS)' +
            '(OA;;CCDC;bf967aa8-0de6-11d0-a285-00aa003049e2;;PO)' +
            '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
            '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)' +
            '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
            '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;PS)' +
            '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;CO)' +
            '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;CO)' +
            '(OA;;WP;3e0abfd0-126a-11d0-a060-00aa006c33ed;' +
            'bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
            '(OA;;WP;5f202010-79a5-11d0-9020-00c04fc2d4cf;' +
            'bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
            '(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;' +
            'bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
            '(OA;;WP;bf967953-0de6-11d0-a285-00aa003049e2;' +
            'bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
            '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)'
        )
    }
}
