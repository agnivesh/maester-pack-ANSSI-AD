function Get-MtAnssiAdAttributeSet {
    <#
    .SYNOPSIS
    Returns the GUID of the property set that an attribute belongs to.

    .DESCRIPTION
    In the object type tree of an access check, a property set stands above its attributes
    (MS-ADTS 5.1.3.3.3), so an entry for the set covers each of them. The map holds the
    attributes of Get-MtAnssiAdAceRule and of the rules that checks add to it which belong to a
    set, by the attributeSecurityGuid of Microsoft's schema (MS-ADA1, MS-ADA2 and MS-ADA3):
    member in Membership, msDS-AllowedToActOnBehalfOfOtherIdentity and userAccountControl in User
    Account Restrictions, servicePrincipalName and altSecurityIdentities in Public Information,
    scriptPath and userPrincipalName in User Logon. The specification gives none for the others;
    msDS-KeyCredentialLink is not in it.

    .PARAMETER AttributeGuid
    The schemaIDGUID of the attribute.

    .EXAMPLE
    Get-MtAnssiAdAttributeSet -AttributeGuid 'bf9679c0-0de6-11d0-a285-00aa003049e2'

    Returns bc0ac240-79a9-11d0-9020-00c04fc2d4cf, or an empty string for an attribute without set.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $AttributeGuid
    )

    $set = @{
        'bf9679c0-0de6-11d0-a285-00aa003049e2' = 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf'
        '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' = '4c164200-20c0-11d0-a768-00aa006e0529'
        'f3a64788-5306-11d1-a9c5-0000f80367c1' = 'e48d0154-bcf8-11d1-8702-00c04fb96050'
        '00fbf30c-91fe-11d1-aebc-0000f80367c1' = 'e48d0154-bcf8-11d1-8702-00c04fb96050'
        'bf967a68-0de6-11d0-a285-00aa003049e2' = '4c164200-20c0-11d0-a768-00aa006e0529'
        'bf9679a8-0de6-11d0-a285-00aa003049e2' = '5f202010-79a5-11d0-9020-00c04fc2d4cf'
        '28630ebf-41d5-11d1-a9c1-0000f80367c1' = '5f202010-79a5-11d0-9020-00c04fc2d4cf'
    }
    return [string]$set[$AttributeGuid]
}
