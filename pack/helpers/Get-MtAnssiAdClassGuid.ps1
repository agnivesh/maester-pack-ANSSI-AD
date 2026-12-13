function Get-MtAnssiAdClassGuid {
    <#
    .SYNOPSIS
    Returns the schemaIDGUID of the class of an object.

    .DESCRIPTION
    The GUIDs come from Microsoft's schema pages (Microsoft Learn, Active Directory schema; for
    delegated managed service accounts MS-ADSC 2.135) and are the same in every forest. The class
    of an object is the last value of objectClass, its most specific structural class (MS-ADTS
    3.1.1.2.4.3). The map holds the classes that the permission checks assess; for another class
    the result is empty, and Get-MtAnssiAdClassProblem decides whether that matters.

    .PARAMETER ObjectClass
    The values of objectClass, in the order the directory returns them.

    .EXAMPLE
    Get-MtAnssiAdClassGuid -ObjectClass 'top', 'person', 'organizationalPerson', 'user'

    Returns bf967aba-0de6-11d0-a285-00aa003049e2.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $guid = @{
        'attributeSchema'                     = 'bf967a80-0de6-11d0-a285-00aa003049e2'
        'builtinDomain'                       = 'bf967a81-0de6-11d0-a285-00aa003049e2'
        'certificationAuthority'              = '3fdfee50-47f4-11d1-a9c3-0000f80367c1'
        'classSchema'                         = 'bf967a83-0de6-11d0-a285-00aa003049e2'
        'computer'                            = 'bf967a86-0de6-11d0-a285-00aa003049e2'
        'configuration'                       = 'bf967a87-0de6-11d0-a285-00aa003049e2'
        'contact'                             = '5cb41ed0-0e4c-11d0-a286-00aa003049e2'
        'container'                           = 'bf967a8b-0de6-11d0-a285-00aa003049e2'
        'cRLDistributionPoint'                = '167758ca-47f3-11d1-a9c3-0000f80367c1'
        'dMD'                                 = 'bf967a8f-0de6-11d0-a285-00aa003049e2'
        'dnsNode'                             = 'e0fa1e8c-9b45-11d0-afdd-00c04fd930c9'
        'dnsZone'                             = 'e0fa1e8b-9b45-11d0-afdd-00c04fd930c9'
        'domainDNS'                           = '19195a5b-6da0-11d0-afd3-00c04fd930c9'
        'foreignSecurityPrincipal'            = '89e31c12-8530-11d0-afda-00c04fd930c9'
        'group'                               = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
        'groupPolicyContainer'                = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
        'inetOrgPerson'                       = '4828cc14-1437-45bc-9b07-ad6f015e5f28'
        'lostAndFound'                        = '52ab8671-5709-11d1-a9c6-0000f80367c1'
        'msDFSR-Connection'                   = 'e58f972e-64b5-46ef-8d8b-bbc3e1897eab'
        'msDFSR-Content'                      = '64759b35-d3a1-42e4-b5f1-a3de162109b3'
        'msDFSR-ContentSet'                   = '4937f40d-a6dc-4d48-97ca-06e5fbfd3f16'
        'msDFSR-GlobalSettings'               = '7b35dbad-b3ec-486a-aad4-2fec9d6ea6f6'
        'msDFSR-LocalSettings'                = 'fa85c591-197f-477e-83bd-ea5a43df2239'
        'msDFSR-Member'                       = '4229c897-c211-437c-a5ae-dbf705b696e5'
        'msDFSR-ReplicationGroup'             = '1c332fe0-0c2a-4f32-afca-23c5e45a9e77'
        'msDFSR-Subscriber'                   = 'e11505d7-92c4-43e7-bf5c-295832ffc896'
        'msDFSR-Subscription'                 = '67212414-7bcc-4609-87e0-088dad8abdee'
        'msDFSR-Topology'                     = '04828aa9-6e42-4e80-b962-e2fe00754d17'
        'msDS-DelegatedManagedServiceAccount' = '0feb936f-47b3-49f2-9386-1dedc2c23765'
        'msDS-GroupManagedServiceAccount'     = '7b8b558a-93a5-4af7-adca-c017e67f1057'
        'msDS-ManagedServiceAccount'          = 'ce206244-5827-4a86-ba1c-1c0c386c1b64'
        'msKds-ProvRootKey'                   = 'aa02fd41-17e0-4f18-8687-b2239649736b'
        'msPKI-Enterprise-Oid'                = '37cfd85c-6719-4ad8-8f9e-8678ba627563'
        'msPKI-PrivateKeyRecoveryAgent'       = '1562a632-44b9-4a7e-a2d3-e426c96a3acc'
        'organizationalUnit'                  = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
        'pKICertificateTemplate'              = 'e5209ca2-3bba-11d2-90cc-00c04fd91ab1'
        'pKIEnrollmentService'                = 'ee4aa692-3bba-11d2-90cc-00c04fd91ab1'
        'secret'                              = 'bf967aae-0de6-11d0-a285-00aa003049e2'
        'site'                                = 'bf967ab3-0de6-11d0-a285-00aa003049e2'
        'subSchema'                           = '5a8b3261-c38d-11d1-bbc9-0080c76670c0'
        'user'                                = 'bf967aba-0de6-11d0-a285-00aa003049e2'
    }
    return [string]$guid[[string]@($ObjectClass)[-1]]
}
