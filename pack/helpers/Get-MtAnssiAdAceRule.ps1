function Get-MtAnssiAdAceRule {
    <#
    .SYNOPSIS
    Returns the table of dangerous rights that the ANSSI permission checks look for.

    .DESCRIPTION
    Each row names a control, its ANSSI level (1: usable without a major prerequisite, 2:
    potentially dangerous), the access mask bits it needs (all of them), the object type GUID
    the entry must carry ('' for an entry without object type, '*' for any) and, when the right
    only matters on some object classes, those classes (a case-insensitive set, $null for any).
    The first matching row is the most telling control of an entry.

    Creating child objects matters on containers that hold sensitive children, such as the
    topology of a DFSR replication group, where it adds a member. On a certificate template,
    writing any one attribute is level 1; an entry for the enrollment or autoenrollment right is
    not such a write (IgnoreType).

    Writing one attribute matters only on the classes that have it: elsewhere the entry grants
    nothing (MS-ADTS 5.1.3.3.3), as when an entry about group members is inherited by a domain
    controller. Test-MtAnssiAdRuleClass adds the objects that pass an entry on to such classes.

    Writing a property set writes every attribute in it, whatever the class the set is
    documented for. Membership (bc0ac240) holds member, User-Account-Restrictions (4c164200)
    holds msDS-AllowedToActOnBehalfOfOtherIdentity, Public-Information (e48d0154) holds
    servicePrincipalName, altSecurityIdentities and userPrincipalName, User-Logon (5f202010)
    holds scriptPath and profilePath. No other set that
    Microsoft documents holds an attribute of this table (the lists end with Windows Server 2012).
    By default one such entry grants writing: the account that creates a computer may write its
    User-Account-Restrictions. It is reported when that account is not trusted.

    The other GUIDs (Microsoft Learn, Active Directory schema): member and Self-Membership
    bf9679c0, User-Force-Change-Password 00299570, DS-Replication-Get-Changes-All 1131f6ad,
    msDS-KeyCredentialLink 5b47d60f, gPLink f30e3bbe, gPCFileSysPath f30e3bc1,
    servicePrincipalName and Validated-SPN f3a64788, altSecurityIdentities 00fbf30c, managedBy
    0296c120, userAccountControl bf967a68, scriptPath bf9679a8, userPrincipalName 28630ebb.

    .EXAMPLE
    Get-MtAnssiAdAceRule

    Returns the rows in matching order.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $container = @('container', 'groupPolicyContainer', 'domainDNS', 'configuration', 'dMD',
        'msDFSR-ReplicationGroup', 'msDFSR-Topology', 'msDFSR-Content', 'msDFSR-LocalSettings',
        'msDFSR-Subscriber')
    $account = @('user', 'computer')
    $group = @('group')
    $linked = @('site', 'domainDNS', 'organizationalUnit')
    $ncRoot = @('domainDNS', 'configuration', 'dMD')
    $gpo = @('groupPolicyContainer')
    $enrollmentRight = @('0e10c968-78fb-11d2-90d4-00c04f79dc55',
        'a05b8cc2-17bc-4802-a710-e7c15ab866a2')
    $rows = @(
        , @('GenericAll', 1, 0x10000000, '*', $null)
        , @('GenericAll', 1, 0xF01FF, '*', $null)
        , @('WriteDacl', 1, 0x40000, '*', $null)
        , @('WriteOwner', 1, 0x80000, '*', $null)
        , @('GenericWrite', 1, 0x40000000, '*', $null)
        , @('GenericWrite', 1, 0x20, '', $null)
        , @('AllExtendedRights', 1, 0x100, '', $null)
        , @('ResetPassword', 1, 0x100, '00299570-246d-11d0-a768-00aa006e0529', $account)
        , @('Replication', 1, 0x100, '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', $ncRoot)
        , @('WriteMember', 1, 0x20, 'bf9679c0-0de6-11d0-a285-00aa003049e2', $group)
        , @('WriteMember', 1, 0x8, 'bf9679c0-0de6-11d0-a285-00aa003049e2', $group)
        , @('WriteMember', 1, 0x8, '', @('group'))
        , @('WriteMember', 1, 0x20, 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf', $group)
        , @('KeyCredentialLink', 1, 0x20, '5b47d60f-6090-40b2-9f37-2a4de88f3063', $account)
        , @('ResourceDelegation', 1, 0x20, '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79', $account)
        , @('ResourceDelegation', 1, 0x20, '4c164200-20c0-11d0-a768-00aa006e0529', $account)
        , @('GpLink', 1, 0x20, 'f30e3bbe-9ff0-11d1-b603-0000f80367c1', $linked)
        , @('GpoFilePath', 1, 0x20, 'f30e3bc1-9ff0-11d1-b603-0000f80367c1', $gpo)
        , @('WriteUserAccountControl', 1, 0x20, 'bf967a68-0de6-11d0-a285-00aa003049e2', $account)
        , @('WriteTemplateProperty', 1, 0x20, '*', @('pKICertificateTemplate'), $enrollmentRight)
        , @('WriteSpn', 2, 0x20, 'f3a64788-5306-11d1-a9c5-0000f80367c1', $account)
        , @('WriteSpn', 2, 0x8, 'f3a64788-5306-11d1-a9c5-0000f80367c1', $account)
        , @('AllValidatedWrites', 2, 0x8, '', ($account + 'group'))
        , @('WriteAltIdentity', 2, 0x20, '00fbf30c-91fe-11d1-aebc-0000f80367c1', $account)
        , @('WritePublicInformation', 2, 0x20, 'e48d0154-bcf8-11d1-8702-00c04fb96050', $account)
        , @('WriteManagedBy', 2, 0x20, '0296c120-40da-11d1-a9c0-0000f80367c1', ($account + 'group'))
        , @('WriteScriptPath', 2, 0x20, 'bf9679a8-0de6-11d0-a285-00aa003049e2', $account)
        , @('WriteScriptPath', 2, 0x20, '5f202010-79a5-11d0-9020-00c04fc2d4cf', $account)
        , @('WriteUserPrincipalName', 2, 0x20, '28630ebb-41d5-11d1-a9c1-0000f80367c1', $account)
        , @('CreateChild', 2, 0x1, '*', $container)
    )
    foreach ($row in $rows) {
        $class = $null
        if ($null -ne $row[4]) {
            $class = [System.Collections.Generic.HashSet[string]]::new([string[]]$row[4],
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        [PSCustomObject]@{
            Control    = $row[0]
            Level      = $row[1]
            Mask       = [uint32]$row[2]
            ObjectType = $row[3]
            Class      = $class
            IgnoreType = $row[5]
        }
    }
}
