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

    Creating children matters on containers with sensitive children, such as the topology of a
    DFSR replication group, where it adds a member. Ignored (IgnoreType) are the classes that
    Exchange lets its groups create everywhere, and the enrollment rights as a write on a
    template, where writing any attribute is level 1.

    Full control, WriteDacl and WriteOwner concern the whole object: an entry with an object type
    gives them only when it is the class of the object (MS-ADTS 5.1.3.3.3). Exchange sets such an
    entry for msExchDynamicDistributionList on the domain. Writing one attribute matters only on
    the classes that have it. Test-MtAnssiAdRuleClass adds the objects that pass an entry on to
    such classes.

    Writing a property set writes every attribute in it, whatever class it is documented for:
    Membership (bc0ac240) holds member, User-Account-Restrictions (4c164200)
    msDS-AllowedToActOnBehalfOfOtherIdentity, Public-Information (e48d0154) servicePrincipalName,
    altSecurityIdentities and userPrincipalName, User-Logon (5f202010) scriptPath and profilePath.
    By default the account that creates a computer may write its User-Account-Restrictions; it is
    reported when it is not trusted.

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
    $exchangeChild = @(Get-MtAnssiAdHarmlessChildGuid)
    $rows = @(
        , @('GenericAll', 1, 0x10000000, '', $null)
        , @('GenericAll', 1, 0xF01FF, '', $null)
        , @('WriteDacl', 1, 0x40000, '', $null)
        , @('WriteOwner', 1, 0x80000, '', $null)
        , @('GenericWrite', 1, 0x40000000, '', $null)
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
        , @('WriteUserPrincipalName', 2, 0x20, '28630ebb-41d5-11d1-a9c1-0000f80367c1', $account)
        , @('CreateChild', 2, 0x1, '*', $container, $exchangeChild)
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

function Get-MtAnssiAdAceRuleBit {
    <#
    .SYNOPSIS
    Returns access mask bits that tell quickly whether an entry can match a rule.

    .DESCRIPTION
    An entry that matches a rule holds every bit of the rule's mask, so it is enough to keep one
    bit of each rule: an entry that holds none of the bits returned matches no rule and can be
    skipped. The masks are taken from the smallest up, and a mask that shares a bit with those
    already kept adds nothing. Full control (0xF01FF) therefore does not bring in the read bits,
    which almost every entry holds. A mask of several bits that shares none adds all its bits.

    .PARAMETER Rule
    The rules, in the form of the rows of Get-MtAnssiAdAceRule.

    .EXAMPLE
    Get-MtAnssiAdAceRuleBit -Rule (Get-MtAnssiAdAceRule)

    Returns the bits to give to Get-MtAnssiAdObjectAceControl as RuleBit.
    #>
    [CmdletBinding()]
    [OutputType([uint32])]
    param(
        [Parameter(Mandatory)]
        [object[]] $Rule
    )

    $ruleBit = [uint32]0
    foreach ($mask in ($Rule.Mask | Sort-Object)) {
        if (($mask -band $ruleBit) -eq 0) { $ruleBit = $ruleBit -bor $mask }
    }
    return $ruleBit
}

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
    Account Restrictions, servicePrincipalName, altSecurityIdentities and userPrincipalName in
    Public Information, scriptPath in User Logon. The specification gives none for the others;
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
        '28630ebb-41d5-11d1-a9c1-0000f80367c1' = 'e48d0154-bcf8-11d1-8702-00c04fb96050'
    }
    return [string]$set[$AttributeGuid]
}

function Get-MtAnssiAdWriteRoot {
    <#
    .SYNOPSIS
    Returns the class GUID under which an entry that allows writing covers every property.

    .DESCRIPTION
    A property write whose object type is the class of the object covers all its properties
    (MS-ADTS 5.1.3.3.3). On an object that passes entries on (Get-MtAnssiAdCarriedClass), the
    class of the objects below counts in the same way when they inherit the entry. Returns the
    object type of the entry in that case, and otherwise the GUID of the object's own class.

    .PARAMETER Ace
    The entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER ObjectClass
    The values of objectClass of the object, the most specific last.

    .EXAMPLE
    Get-MtAnssiAdWriteRoot -Ace $ace -ObjectClass 'top', 'domainDNS'

    Returns the GUID of group for an inherited entry on the class group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $type = [string]$Ace.ObjectType
    if ($type -and $Ace.Inherits -and $Ace.InheritedObjectType -in @('', $type)) {
        foreach ($class in Get-MtAnssiAdCarriedClass -ObjectClass $ObjectClass) {
            if ((Get-MtAnssiAdClassGuid -ObjectClass $class) -eq $type) { return $type }
        }
    }
    if ($Ace.InheritOnly) { return '' }
    return Get-MtAnssiAdClassGuid -ObjectClass $ObjectClass
}

function Select-MtAnssiAdAceControl {
    <#
    .SYNOPSIS
    Returns the first dangerous-right rule that an allow entry grants and no earlier deny cancels.

    .DESCRIPTION
    Goes through the rules of Get-MtAnssiAdAceRule in order. An entry matches a rule when its mask
    holds all of the rule's bits, its object type fits the rule ('*' takes any, '' only an entry
    without object type, a GUID only that GUID), the object type is not one the rule ignores
    (IgnoreType) and, for a rule limited to some classes, the object has one of them or passes the
    entry on to objects that do (Test-MtAnssiAdRuleClass). For a property write (0x20) and for the
    rights on the object as a whole (full control, permissions, owner), an entry whose object type
    is the class of the object itself counts as one without object type: the class is the root of
    the object type tree, above every property (MS-ADTS 5.1.3.3.3). An entry whose object type is
    the property set of the rule's attribute counts the same way (the set stands above the
    attribute in that tree). The class of objects below that inherit the entry counts too
    (Get-MtAnssiAdWriteRoot). Parent and auxiliary classes are not in that tree, and it does not
    hold for control access rights, validated writes (5.1.3.3.4 and 5.1.3.3.5) and the creation of
    children. A matched rule is cancelled when Test-MtAnssiAdDenied finds it denied wherever the
    entry gives it. Returns the first rule that is matched and not cancelled, or nothing. The
    tests are written inline because this runs for every candidate entry.

    .PARAMETER Ace
    The allow entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER Deny
    The deny entries that come before it in the DACL.

    .PARAMETER Rule
    The rows of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Select-MtAnssiAdAceControl -Ace $ace -Deny $deny -Rule (Get-MtAnssiAdAceRule) `
        -ObjectClass $class

    Returns the WriteDacl rule for an entry that grants WRITE_DAC with no deny in front of it.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowEmptyCollection()]
        [object[]] $Deny = @(),

        [Parameter(Mandatory)]
        [object[]] $Rule,

        [AllowEmptyCollection()]
        [string[]] $ObjectClass = @()
    )

    $classGuid = Get-MtAnssiAdWriteRoot -Ace $Ace -ObjectClass $ObjectClass
    $ruleObjectTypes = @($Rule.ObjectType)
    # Create child, validated write and control access: the object type is no part of the tree.
    $outsideTree = 0x1, 0x8, 0x100
    $typeByIsTree = @{
        $true  = $Ace.ObjectType -replace "^$classGuid$", ''
        $false = $Ace.ObjectType
    }
    foreach ($row in $Rule) {
        if (($Ace.Mask -band $row.Mask) -ne $row.Mask) { continue }
        $type = $typeByIsTree[$row.Mask -notin $outsideTree]
        # A set with a rule row of its own (Membership, Public-Information, ...) keeps matching
        # that row; the expansion only fills sets no row covers, such as User-Logon for scriptPath.
        $setMatch = $row.Mask -eq 0x20 -and $type -and $type -notin $ruleObjectTypes -and
        (Get-MtAnssiAdAttributeSet -AttributeGuid ([string]$row.ObjectType)) -eq $type
        if ($row.ObjectType -notin @('*', $type) -and -not $setMatch) { continue }
        if ($Ace.ObjectType -in $row.IgnoreType) { continue }
        if (-not (Test-MtAnssiAdRuleClass -Ace $Ace -Rule $row -ObjectClass $ObjectClass)) {
            continue
        }
        if (-not (Test-MtAnssiAdDenied -Ace $Ace -Deny $Deny -Rule $row -ObjectClass $ObjectClass `
                    -WriteRoot $classGuid)) { return $row }
    }
}

function Test-MtAnssiAdAllowAceCandidate {
    <#
    .SYNOPSIS
    Tells whether an allow ACE is a candidate for rule evaluation on an object.

    .DESCRIPTION
    Skips non-allow entries, entries whose mask holds none of the rule bits, inherit-only entries
    that cannot propagate to carried classes, and entries whose trustee is trusted.

    .PARAMETER Ace
    The access control entry.

    .PARAMETER RuleBit
    The bits of Get-MtAnssiAdAceRuleBit.

    .PARAMETER UntrustedSid
    The SIDs that are not trusted, from Select-MtAnssiAdUntrustedSid.

    .PARAMETER HasCarried
    Whether the object has carried classes that can inherit entries.

    .EXAMPLE
    Test-MtAnssiAdAllowAceCandidate -Ace $ace -RuleBit $bits -UntrustedSid $set -HasCarried $true

    Returns $true when the allow ACE should be checked against the rule table.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [uint32] $RuleBit,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $UntrustedSid,

        [Parameter(Mandatory)]
        [bool] $HasCarried
    )

    if ($Ace.Type -ne 'Allow' -or ($Ace.Mask -band $RuleBit) -eq 0) { return $false }
    if ($Ace.InheritOnly -and (-not $Ace.Inherits -or -not $HasCarried)) { return $false }
    return $UntrustedSid.Contains([string]$Ace.Sid)
}

function Get-MtAnssiAdObjectAceControl {
    <#
    .SYNOPSIS
    Lists the dangerous rights that the DACL of one object grants to untrusted principals.

    .DESCRIPTION
    Goes through the DACL entries in order. Inherit-only entries are skipped unless they propagate
    to carried classes (Inherits is true and Get-MtAnssiAdCarriedClass is non-empty); active
    directory also marks an inherited entry meant for another class as inherit-only. Deny entries
    are kept for the allow entries that follow them, inherit-only ones too: an allow entry can
    also give a right below (Test-MtAnssiAdDenied). An allow entry whose mask holds none of the
    rule bits, or whose trustee is trusted, is skipped; for the others, Select-MtAnssiAdAceControl
    picks the right, if any. Returns one row per entry with a right: DistinguishedName, Name,
    DisplayName, Sid, Control, Level and IsInherited.

    .PARAMETER Object
    One object, as returned by Search-MtAnssiAdObjectSecurity, with its DACL read.

    .PARAMETER UntrustedSid
    The SIDs that are not trusted, from Select-MtAnssiAdUntrustedSid.

    .PARAMETER Rule
    The rows of Get-MtAnssiAdAceRule.

    .PARAMETER RuleBit
    The bits of Get-MtAnssiAdAceRuleBit, used to skip harmless entries quickly.

    .EXAMPLE
    Get-MtAnssiAdObjectAceControl -Object $object -UntrustedSid $untrusted -Rule $rule `
        -RuleBit $bits

    Returns the dangerous rights held by untrusted principals on the object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Object,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $UntrustedSid,

        [Parameter(Mandatory)]
        [object[]] $Rule,

        [Parameter(Mandatory)]
        [uint32] $RuleBit
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $deny = [System.Collections.Generic.List[object]]::new()
    $carried = @(Get-MtAnssiAdCarriedClass -ObjectClass $Object.ObjectClass)
    $hasCarried = $carried.Count -gt 0
    foreach ($ace in $Object.Ace) {
        if ($ace.Type -eq 'Deny') { $deny.Add($ace); continue }
        $applies = Test-MtAnssiAdAllowAceCandidate -Ace $ace -RuleBit $RuleBit `
            -UntrustedSid $UntrustedSid -HasCarried $hasCarried
        if (-not $applies) { continue }
        $match = Select-MtAnssiAdAceControl -Ace $ace -Deny $deny.ToArray() -Rule $Rule `
            -ObjectClass $Object.ObjectClass
        if ($null -ne $match) {
            $rows.Add([PSCustomObject]@{
                    DistinguishedName = $Object.DistinguishedName
                    Name              = $Object.Name
                    DisplayName       = [string]$Object.DisplayName
                    Sid               = $ace.Sid
                    Control           = $match.Control
                    Level             = $match.Level
                    IsInherited       = $ace.IsInherited
                })
        }
    }
    return $rows.ToArray()
}

function Get-MtAnssiAdAceControl {
    <#
    .SYNOPSIS
    Lists the dangerous rights that untrusted principals hold on directory objects.

    .DESCRIPTION
    For each object read by Search-MtAnssiAdObjectSecurity, returns an Owner row (level 1) when the
    owner is not trusted, since an owner can always rewrite the DACL, then one row per DACL entry
    that grants a right of Get-MtAnssiAdAceRule to an untrusted principal (see
    Get-MtAnssiAdObjectAceControl). Trust is decided once per distinct SID by
    Select-MtAnssiAdUntrustedSid. Each row has DistinguishedName, Name, DisplayName (the one a
    caller gave the object, or empty), Sid, Control, Level and IsInherited.

    Throws for an object whose DACL was not read (Ace $null): the caller decides what an
    unreadable object means before asking for its rights.

    .PARAMETER Object
    The objects, as returned by Search-MtAnssiAdObjectSecurity.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected: the caller builds the set, forest-wide groups included
    (see Select-MtAnssiAdUntrustedSid).

    .PARAMETER Rule
    The rights to look for, in the form of the rows of Get-MtAnssiAdAceRule. Without it, or with
    an empty list, the rows of Get-MtAnssiAdAceRule are used. The owner check does not depend on it.

    .EXAMPLE
    Get-MtAnssiAdAceControl -Object $objects -TrustedSid $trusted

    Returns the dangerous rights held by untrusted principals on the objects.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Rule
    )

    $rule = @($Rule | Where-Object { $null -ne $_ })
    if ($rule.Count -eq 0) { $rule = @(Get-MtAnssiAdAceRule) }
    $ruleBit = Get-MtAnssiAdAceRuleBit -Rule $rule

    $allSid = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Object) {
        if ($null -eq $item.Ace) {
            throw "The DACL of '$($item.DistinguishedName)' was not read: its rights are unknown."
        }
        $null = $allSid.Add([string]$item.OwnerSid)
        foreach ($ace in $item.Ace) { $null = $allSid.Add([string]$ace.Sid) }
    }
    $untrusted = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(Select-MtAnssiAdUntrustedSid -Sid @($allSid) -TrustedSid $TrustedSid),
        [System.StringComparer]::OrdinalIgnoreCase)

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Object) {
        if ($untrusted.Contains([string]$item.OwnerSid)) {
            $rows.Add([PSCustomObject]@{
                    DistinguishedName = $item.DistinguishedName
                    Name              = $item.Name
                    DisplayName       = [string]$item.DisplayName
                    Sid               = [string]$item.OwnerSid
                    Control           = 'Owner'
                    Level             = 1
                    IsInherited       = $false
                })
        }
        foreach ($found in @(Get-MtAnssiAdObjectAceControl -Object $item -UntrustedSid $untrusted `
                    -Rule $rule -RuleBit $ruleBit)) {
            $rows.Add($found)
        }
    }
    return $rows.ToArray()
}

function Get-MtAnssiAdDaclEnd {
    <#
    .SYNOPSIS
    Returns the position just after the DACL of a security descriptor, after checking it fits.

    .DESCRIPTION
    An ACL header (MS-DTYP 2.4.5) holds the revision, a reserved byte, the ACL size in bytes (2
    bytes, little-endian), the number of entries and a reserved word. Throws when the header or
    the size it announces does not fit in the descriptor, or the size is smaller than the header,
    so a caller never reads entries outside the DACL; and when the position is inside the 20-byte
    header of the descriptor, whose bytes could pass as an empty DACL. Throws too when the
    revision is neither 2 nor 4 (used for object entries), the two that MS-DTYP defines.

    .PARAMETER Descriptor
    The self-relative security descriptor.

    .PARAMETER Offset
    The position of the DACL, from the descriptor header.

    .EXAMPLE
    Get-MtAnssiAdDaclEnd -Descriptor $descriptor -Offset $daclOffset

    Returns the offset of the first byte after the DACL.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Descriptor,

        [Parameter(Mandatory)]
        [long] $Offset
    )

    if ($Offset -lt 20) {
        throw "The DACL at position $Offset lies inside the header of the security descriptor."
    }
    if ($Offset + 8 -gt $Descriptor.Length) {
        throw "The DACL at position $Offset does not fit in the security descriptor."
    }
    if ($Descriptor[$Offset] -notin 2, 4) {
        throw "The DACL has revision $($Descriptor[$Offset]), not 2 or 4."
    }
    $size = [BitConverter]::ToUInt16($Descriptor, $Offset + 2)
    if ($size -lt 8 -or $Offset + $size -gt $Descriptor.Length) {
        throw ("The DACL at position $Offset has a size of $size that does not fit in the " +
            'security descriptor.')
    }

    return $Offset + $size
}

function Get-MtAnssiAdDescriptorControl {
    <#
    .SYNOPSIS
    Checks the header of a security descriptor and returns its control flags.

    .DESCRIPTION
    The header of a self-relative security descriptor (MS-DTYP 2.4.6) has 20 bytes: the
    revision, which is 1, a reserved byte, the control flags and four offsets. The
    self-relative flag (SR, 0x8000) says that the offsets count from the start of the bytes.
    Throws when the bytes are fewer than the header, the revision is not 1 or the flag is
    clear: the offsets then mean nothing, and an owner or a DACL read through them would be wrong.

    .PARAMETER Descriptor
    The bytes of the security descriptor.

    .EXAMPLE
    Get-MtAnssiAdDescriptorControl -Descriptor $bytes

    Returns, for example, 0x8004: self-relative, with a DACL.
    #>
    [CmdletBinding()]
    [OutputType([uint16])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]] $Descriptor
    )

    if ($Descriptor.Length -lt 20) {
        throw "The security descriptor has $($Descriptor.Length) bytes, fewer than its header."
    }
    if ($Descriptor[0] -ne 1) {
        throw "The security descriptor has revision $($Descriptor[0]), not 1."
    }
    $control = [BitConverter]::ToUInt16($Descriptor, 2)
    if (($control -band 0x8000) -eq 0) {
        throw 'The security descriptor is not self-relative: its offsets cannot be read.'
    }
    return $control
}

function Get-MtAnssiAdObjectRule {
    <#
    .SYNOPSIS
    Returns the dangerous rights on objects that are not accounts, groups or policies.

    .DESCRIPTION
    The rows of Get-MtAnssiAdAceRule that matter on any object: full control, changing the
    permissions or the owner, writing every attribute, every extended right, and creating child
    objects. Rows for one right that matters on an object type can be added.

    With ServiceObject, creating only accounts, groups, contacts or organizational units does not
    count (Get-MtAnssiAdHarmlessChildGuid): for the objects of a service that reads none of them.

    .PARAMETER Extra
    The rights to add, each a hashtable with Control, Level, Mask and ObjectType.

    .PARAMETER ServiceObject
    The rules are for the objects of the DFS Replication or DNS service.

    .EXAMPLE
    Get-MtAnssiAdObjectRule -Extra @{ Control = 'X'; Level = 1; Mask = 0x20; ObjectType = $guid }

    Returns the rows to give to Get-MtAnssiAdAceControl.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowEmptyCollection()]
        [hashtable[]] $Extra = @(),

        [switch] $ServiceObject
    )

    $general = 'GenericAll', 'WriteDacl', 'WriteOwner', 'GenericWrite', 'AllExtendedRights',
    'CreateChild'
    foreach ($row in Get-MtAnssiAdAceRule | Where-Object { $_.Control -in $general }) {
        if ($ServiceObject -and $row.Control -eq 'CreateChild') {
            $row.IgnoreType = @(Get-MtAnssiAdHarmlessChildGuid -Account)
        }
        $row
    }
    foreach ($row in $Extra) {
        [PSCustomObject]@{
            Control = $row.Control; Level = $row.Level; Mask = [uint32]$row.Mask
            ObjectType = $row.ObjectType; Class = $null; IgnoreType = $null
        }
    }
}

function Search-MtAnssiAdObjectSecurity {
    <#
    .SYNOPSIS
    Reads the owner and the DACL of directory objects with the pack's own search.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap with the SD flags control set to owner, group and DACL (7, never the
    SACL), reads nTSecurityDescriptor as bytes with name, objectClass and the extra attributes
    asked, and returns each object through ConvertFrom-MtAnssiAdSecurityRow: an object whose
    descriptor was not returned or does not parse has Ace $null and a Problem. Throws when the
    search fails, so a caller never takes a failed read for a harmless DACL.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SearchBase
    The object to read, or the base of the search.

    .PARAMETER Scope
    Base (the default), OneLevel or Subtree.

    .PARAMETER Filter
    The LDAP filter; (objectClass=*) by default.

    .PARAMETER Attribute
    Extra attributes to read as text.

    .EXAMPLE
    Search-MtAnssiAdObjectSecurity -Evidence $adState.ProtocolEvidence -SearchBase $dn

    Returns the owner and DACL entries of that object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SearchBase,

        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Base',

        [string] $Filter = '(objectClass=*)',

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $rows = Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase $SearchBase -Scope $Scope `
        -Filter $Filter -Attribute (@('name', 'objectClass') + $Attribute) `
        -BinaryAttribute 'nTSecurityDescriptor' -SecurityDescriptorFlags 7
    $objects = foreach ($row in $rows) { ConvertFrom-MtAnssiAdSecurityRow -Row $row }
    return @($objects)
}

function Get-MtAnssiAdObjectSecurity {
    <#
    .SYNOPSIS
    Reads the owner and DACL of objects named by their distinguished names.

    .DESCRIPTION
    Reads each object with one base search of Search-MtAnssiAdObjectSecurity (SD flags for owner,
    group and DACL), with the extra attributes asked, and returns the objects in the order of the
    names given. An object whose descriptor cannot be judged carries a Problem and Ace $null.
    So does an object that the search does not return, or whose search answers noSuchObject
    (Test-MtAnssiAdNoSuchObject): it is missing, or hidden from the identity that read. Its
    Attribute is $null and its Name is its distinguished name. The caller counts it as not
    assessed and still judges the others. Throws when a search fails for another reason.
    Nothing is cached: every call reads again.

    .PARAMETER ProtocolEvidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER Attribute
    Extra attributes to read as text, such as gPLink.

    .EXAMPLE
    Get-MtAnssiAdObjectSecurity -ProtocolEvidence $evidence -DistinguishedName $dn

    Returns the owner and DACL entries of each object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $ProtocolEvidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [AllowEmptyCollection()]
        [string[]] $Attribute = @()
    )

    $objects = foreach ($name in $DistinguishedName) {
        $found = @()
        $problem = 'Not found by the identity that read.'
        try {
            $found = @(Search-MtAnssiAdObjectSecurity -Evidence $ProtocolEvidence `
                    -SearchBase $name -Scope Base -Attribute $Attribute)
        } catch {
            if (Test-MtAnssiAdInvalidName -ErrorRecord $_) {
                $problem = 'This is not a valid distinguished name.'
            } elseif (-not (Test-MtAnssiAdNoSuchObject -ErrorRecord $_)) { throw }
        }
        if ($found.Count -gt 0) {
            $found[0]
            continue
        }
        [pscustomobject]@{
            DistinguishedName = $name
            Name              = $name
            ObjectClass       = @()
            OwnerSid          = $null
            Ace               = $null
            Attribute         = $null
            Problem           = $problem
        }
    }
    return @($objects)
}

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

function Get-MtAnssiAdRuleTargetGuid {
    <#
    .SYNOPSIS
    Returns the schemaIDGUIDs of the carried descendant classes that a rule can reach.

    .DESCRIPTION
    Resolves the classes that an object passes ACEs on to (Get-MtAnssiAdCarriedClass) and filters
    them by the rule's Class set when present, including classes derived from user when user is
    reached. Returns the schemaIDGUID of each reached class, or an empty array when none apply.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Get-MtAnssiAdRuleTargetGuid -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns the schemaIDGUIDs of the carried classes that the rule reaches on a domain root.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Rule,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $carried = @(Get-MtAnssiAdCarriedClass -ObjectClass $ObjectClass)
    if ($carried.Count -eq 0) { return @() }

    $reached = $carried
    if ($null -ne $Rule.Class) {
        $reached = @($carried | Where-Object { $Rule.Class.Contains($_) })
        # A right on users or computers also matters on the classes derived from them. An
        # organizational unit is carried too, but it is not derived from user, so it is reached
        # only when the rule names it.
        if ('user' -in $reached) {
            $reached = @($carried | Where-Object {
                    $_ -notin 'group', 'groupPolicyContainer', 'organizationalUnit' -or
                    $_ -in $reached })
        }
    }
    if ($reached.Count -eq 0) { return @() }
    return @($reached | ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ })
}

function Get-MtAnssiAdSecurityDescriptorAce {
    <#
    .SYNOPSIS
    Returns the entries of the DACL of a binary security descriptor.

    .DESCRIPTION
    Walks the discretionary access control list (DACL) of a self-relative security descriptor,
    as stored in Active Directory, and returns one object per entry, in order: its position,
    Type (Allow, Deny, ConditionalDeny or Other), raw AceType, access Mask, ObjectType and
    InheritedObjectType (GUID text, empty when absent), the Inherits (by every level
    below), InheritOnly and IsInherited flags,
    Conditional, and the trustee Sid.

    Allow and Deny cover the basic and object entry types (0, 1, 5, 6). The callback entry
    types, whose grant depends on a condition that is not evaluated here, are read with their
    Sid and Conditional set: the allow types (9, 11) as Allow, so that a grant that may apply is
    reported; the deny types (10, 12) as ConditionalDeny, which never cancels a grant. A compound
    allow entry (4) throws, because its grant cannot be read. Any other type is returned as
    Other with no Sid.

    A NULL DACL, which the descriptor marks as present but without an ACL, allows every account
    full control: it is returned as one Allow entry for Everyone (S-1-1-0) with GenericAll. An
    empty DACL, an ACL with no entries, allows nobody and gives nothing. Throws when the
    descriptor does not hold a DACL at all (the DACL-present flag is clear): that is what a
    descriptor read without the DACL, or without the right to read it, looks like, and it must
    not be taken for a NULL DACL.

    The bytes are read directly, so this works on every platform, unlike the .NET access control
    classes, which are not supported outside Windows. Throws when the descriptor is malformed:
    its header must be valid (Get-MtAnssiAdDescriptorControl), the DACL must lie inside
    the descriptor with the size its header announces, and every entry inside the DACL.

    .PARAMETER Descriptor
    The bytes of the security descriptor.

    .EXAMPLE
    Get-MtAnssiAdSecurityDescriptorAce -Descriptor $bytes

    Returns the entries of the DACL.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Descriptor
    )

    $control = Get-MtAnssiAdDescriptorControl -Descriptor $Descriptor
    if (($control -band 0x0004) -eq 0) {
        throw ('The security descriptor holds no DACL: the access it grants cannot be told from ' +
            'a descriptor that was read without it.')
    }
    $daclOffset = [BitConverter]::ToUInt32($Descriptor, 16)
    $entries = [System.Collections.Generic.List[object]]::new()
    if ($daclOffset -eq 0) {
        $entries.Add([PSCustomObject]@{
                Index               = 0
                Type                = 'Allow'
                AceType             = 0
                Mask                = [uint32]0x10000000
                ObjectType          = ''
                InheritedObjectType = ''
                Inherits            = $false
                ReachesChildren     = $false
                InheritOnly         = $false
                IsInherited         = $false
                Conditional         = $false
                Sid                 = 'S-1-1-0'
            })
        return $entries.ToArray()
    }
    $daclEnd = Get-MtAnssiAdDaclEnd -Descriptor $Descriptor -Offset $daclOffset

    $aceCount = [BitConverter]::ToUInt16($Descriptor, $daclOffset + 4)
    $position = $daclOffset + 8
    for ($index = 0; $index -lt $aceCount; $index++) {
        if ($position + 8 -gt $daclEnd) {
            throw "Entry $index of the DACL does not fit in the DACL."
        }
        $size = [int][BitConverter]::ToUInt16($Descriptor, $position + 2)
        if ($size -lt 8 -or $position + $size -gt $daclEnd) {
            throw "Entry $index of the DACL has a size of $size that does not fit."
        }
        $entry = ConvertFrom-MtAnssiAdBinaryAce -Bytes $Descriptor -Offset $position -Index $index
        $entries.Add($entry)
        $position += $size
    }

    return $entries.ToArray()
}

function Get-MtAnssiAdSecurityDescriptorOwnerSid {
    <#
    .SYNOPSIS
    Returns the owner SID of a self-relative security descriptor read over LDAP.

    .DESCRIPTION
    The header of a self-relative security descriptor (MS-DTYP 2.4.6) holds the offset of the
    owner SID at byte 4. Reads the SID there with Get-MtAnssiAdSidAt, byte by byte, so this works
    on every platform. Returns $null when there is no descriptor or the owner offset is 0 (no
    owner, as when the descriptor was read without the owner flag). Throws when the header is
    not valid (Get-MtAnssiAdDescriptorControl), or the owner offset points inside the 20-byte
    header, outside the bytes or at something that is not a SID.

    .PARAMETER Descriptor
    The nTSecurityDescriptor value, as bytes.

    .EXAMPLE
    Get-MtAnssiAdSecurityDescriptorOwnerSid -Descriptor $row.Attribute['nTSecurityDescriptor'][0]

    Returns the owner SID as text, for example S-1-5-21-1-2-3-512.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $Descriptor
    )

    if ($null -eq $Descriptor) { return $null }
    $null = Get-MtAnssiAdDescriptorControl -Descriptor $Descriptor
    $offset = [BitConverter]::ToUInt32($Descriptor, 4)
    if ($offset -eq 0) { return $null }
    if ($offset -lt 20) {
        throw "The owner at position $offset lies inside the header of the security descriptor."
    }
    return Get-MtAnssiAdSidAt -Bytes $Descriptor -Offset $offset
}

function Read-MtAnssiAdObjectAceGuid {
    <#
    .SYNOPSIS
    Reads the object type and inherited object type GUIDs from an object ACE.

    .DESCRIPTION
    Checks that the object flags and each announced 16-byte GUID fit within the entry bounds before
    reading them. Returns ObjectType, InheritedObjectType and the SidOffset that follows.

    .PARAMETER Bytes
    The bytes of the security descriptor.

    .PARAMETER Offset
    The start offset of the ACE in Bytes.

    .PARAMETER End
    The exclusive end offset of the ACE in Bytes (Offset + Size).

    .PARAMETER Index
    The index of the ACE in the DACL, used in error messages.

    .EXAMPLE
    Read-MtAnssiAdObjectAceGuid -Bytes $bytes -Offset 48 -End 84 -Index 0

    Reads the object flags and GUIDs of entry 0 and returns the following SID offset.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [int] $Offset,

        [Parameter(Mandatory)]
        [int] $End,

        [Parameter(Mandatory)]
        [int] $Index
    )

    if ($Offset + 12 -gt $End) {
        throw "Entry $Index is too short for object flags."
    }
    $objectFlags = [BitConverter]::ToUInt32($Bytes, $Offset + 8)
    $sidOffset = $Offset + 12
    $objectType = ''
    $inheritedObjectType = ''

    if ($objectFlags -band 1) {
        if ($sidOffset + 16 -gt $End) {
            throw "Entry $Index is too short for an object GUID."
        }
        $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
        $objectType = [guid]::new($guidBytes).ToString()
        $sidOffset += 16
    }
    if ($objectFlags -band 2) {
        if ($sidOffset + 16 -gt $End) {
            throw "Entry $Index is too short for an object GUID."
        }
        $guidBytes = [byte[]]$Bytes[$sidOffset..($sidOffset + 15)]
        $inheritedObjectType = [guid]::new($guidBytes).ToString()
        $sidOffset += 16
    }

    [PSCustomObject]@{
        ObjectType          = $objectType
        InheritedObjectType = $inheritedObjectType
        SidOffset           = $sidOffset
    }
}

function Test-MtAnssiAdAceAppliesHere {
    <#
    .SYNOPSIS
    Tells whether an ACE and rule apply directly to the object itself.

    .DESCRIPTION
    An inherit-only ACE never applies to the object that carries it. Otherwise the rule applies to
    the object when the rule has no class filter or its classes overlap the object's classes.

    .PARAMETER Ace
    The access control entry.

    .PARAMETER Rule
    One row of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Test-MtAnssiAdAceAppliesHere -Ace $ace -Rule $rule -ObjectClass 'top', 'domainDNS'

    Returns $false when the ACE is inherit-only.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [Parameter(Mandatory)]
        [object] $Rule,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    return -not $Ace.InheritOnly -and ($null -eq $Rule.Class -or $Rule.Class.Overlaps($ObjectClass))
}
