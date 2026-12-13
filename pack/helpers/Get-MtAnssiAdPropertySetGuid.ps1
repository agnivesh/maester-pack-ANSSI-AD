function Get-MtAnssiAdPropertySetGuid {
    <#
    .SYNOPSIS
    Returns the GUIDs of the property sets of Active Directory.

    .DESCRIPTION
    The fifteen property sets of Microsoft Learn (Property Sets, AD Schema), in the order of
    that page: DNS Host Name Attributes, Domain Other Parameters, Domain Password, Email
    Information, General Information, Membership, MS-TS-GatewayAccess, Personal Information,
    Private Information, Public Information, RAS Information, Terminal Server License Server,
    User Account Restrictions, User Logon and Web Information.

    .EXAMPLE
    Get-MtAnssiAdPropertySetGuid

    Returns fifteen GUIDs in lower case.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    return [string[]]@(
        '72e39547-7b18-11d1-adef-00c04fd8d5cd', 'b8119fd0-04f6-4762-ab7a-4986c76b3f9a'
        'c7407360-20bf-11d0-a768-00aa006e0529', 'e45795b2-9455-11d1-aebd-0000f80367c1'
        '59ba2f42-79a2-11d0-9020-00c04fc2d3cf', 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf'
        'ffa6f046-ca4b-4feb-b40d-04dfee722543', '77b5b886-944a-11d1-aebd-0000f80367c1'
        '91e647de-d96f-4b70-9557-d63ff4f3ccd8', 'e48d0154-bcf8-11d1-8702-00c04fb96050'
        '037088f8-0ae1-11d2-b422-00a0c968f939', '5805bc62-bdc9-4428-a5e2-856a0f4c185e'
        '4c164200-20c0-11d0-a768-00aa006e0529', '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        'e45795b3-9455-11d1-aebd-0000f80367c1'
    )
}
