# The default security descriptors that Microsoft documents, without their audit part, and a
# function that turns them into the entries of unit/AnssiDescriptorFixture.ps1.
#
# The descriptors of the classes are those of the last version on
# https://learn.microsoft.com/windows/win32/adschema/c-<class>. The one of AdminSDHolder is that
# of schema versions 44 and 47, MS-ADTS 6.1.1.5.1.
# Dot-source it in a BeforeAll block, after Initialize-AnssiPrivilegedFixture.ps1.

$script:defaultSddl = @{
    'AdminSDHolder' = 'O:DAG:DAD:PAI' +
    '(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RP;037088f8-0ae1-11d2-b422-00a0c968f939;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;RP;037088f8-0ae1-11d2-b422-00a0c968f939;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
    '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)' +
    '(OA;;RPWP;6db69a1c-9422-11d1-aebd-0000f80367c1;;S-1-5-32-561)' +
    '(OA;;RPWP;5805bc62-bdc9-4428-a5e2-856a0f4c185e;;S-1-5-32-561)' +
    '(OA;;LCRPLORC;;4828cc14-1437-45bc-9b07-ad6f015e5f28;RU)' +
    '(OA;;LCRPLORC;;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)' +
    '(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS)' +
    '(OA;CI;RPWPCR;91e647de-d96f-4b70-9557-d63ff4f3ccd8;;PS)' +
    '(A;;CCDCLCSWRPWPLOCRRCWDWO;;;DA)(A;;CCDCLCSWRPWPLOCRRCWDWO;;;EA)' +
    '(A;;CCDCLCSWRPWPLOCRSDRCWDWO;;;BA)(A;;LCRPLORC;;;AU)' +
    '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)'
    'user' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)' +
    '(A;;RPLCLORC;;;PS)(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;PS)' +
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
    '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)' +
    '(OA;;WPRP;6db69a1c-9422-11d1-aebd-0000f80367c1;;S-1-5-32-561)' +
    '(OA;;WPRP;5805bc62-bdc9-4428-a5e2-856a0f4c185e;;S-1-5-32-561)'
    'group' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPLCLORC;;;PS)' +
    '(OA;;CR;ab721a55-1e2f-11d0-9819-00aa0040529b;;AU)' +
    '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)'
    'computer' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
    '(A;;RPCRLCLORCSDDT;;;CO)(OA;;WP;4c164200-20c0-11d0-a768-00aa006e0529;;CO)' +
    '(A;;RPLCLORC;;;AU)(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(A;;CCDC;;;PS)' +
    '(OA;;CCDC;bf967aa8-0de6-11d0-a285-00aa003049e2;;PO)' +
    '(OA;;RPWP;bf967a7f-0de6-11d0-a285-00aa003049e2;;CA)' +
    '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)' +
    '(OA;;RPWP;77B5B886-944A-11d1-AEBD-0000F80367C1;;PS)' +
    '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;PS)' +
    '(OA;;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;;CO)' +
    '(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;CO)' +
    '(OA;;WP;3e0abfd0-126a-11d0-a060-00aa006c33ed;bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
    '(OA;;WP;5f202010-79a5-11d0-9020-00c04fc2d4cf;bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
    '(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
    '(OA;;WP;bf967953-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;CO)' +
    '(OA;;RP;46a9b11d-60ae-405a-b7e8-ff8a58d456d2;;S-1-5-32-560)'
    'container' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'organizationalUnit' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(OA;;CCDC;bf967a86-0de6-11d0-a285-00aa003049e2;;AO)' +
    '(OA;;CCDC;bf967aba-0de6-11d0-a285-00aa003049e2;;AO)' +
    '(OA;;CCDC;bf967a9c-0de6-11d0-a285-00aa003049e2;;AO)' +
    '(OA;;CCDC;bf967aa8-0de6-11d0-a285-00aa003049e2;;PO)(A;;RPLCLORC;;;AU)' +
    '(A;;LCRPLORC;;;ED)(OA;;CCDC;4828CC14-1437-45bc-9B07-AD6F015E5F28;;AO)'
    'domainDNS' = 'D:(A;;RP;;;WD)' +
    '(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;ED)' +
    '(OA;;CR;1131f6ab-9c07-11d1-f79f-00c04fc2dcd2;;ED)' +
    '(OA;;CR;1131f6ac-9c07-11d1-f79f-00c04fc2dcd2;;ED)' +
    '(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;BA)' +
    '(OA;;CR;1131f6ab-9c07-11d1-f79f-00c04fc2dcd2;;BA)' +
    '(OA;;CR;1131f6ac-9c07-11d1-f79f-00c04fc2dcd2;;BA)(A;;RPLCLORC;;;AU)' +
    '(A;;RPWPCRLCLOCCRCWDWOSW;;;DA)(A;CI;RPWPCRLCLOCCRCWDWOSDSW;;;BA)' +
    '(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;SY)(A;CI;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;EA)' +
    '(A;CI;LC;;;RU)' +
    '(OA;CIIO;RP;037088f8-0ae1-11d2-b422-00a0c968f939;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;CIIO;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;CIIO;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;CIIO;RP;4c164200-20c0-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;CIIO;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;bf967aba-0de6-11d0-a285-00aa003049e2;RU)' +
    '(OA;;RP;c7407360-20bf-11d0-a768-00aa006e0529;;RU)' +
    '(OA;CIIO;RPLCLORC;;bf967a9c-0de6-11d0-a285-00aa003049e2;RU)(A;;RPRC;;;RU)' +
    '(OA;CIIO;RPLCLORC;;bf967aba-0de6-11d0-a285-00aa003049e2;RU)(A;;LCRPLORC;;;ED)' +
    '(OA;CIIO;RP;037088f8-0ae1-11d2-b422-00a0c968f939;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;CIIO;RP;59ba2f42-79a2-11d0-9020-00c04fc2d3cf;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;CIIO;RP;bc0ac240-79a9-11d0-9020-00c04fc2d4cf;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;CIIO;RP;4c164200-20c0-11d0-a768-00aa006e0529;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;CIIO;RP;5f202010-79a5-11d0-9020-00c04fc2d4cf;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;CIIO;RPLCLORC;;4828CC14-1437-45bc-9B07-AD6F015E5F28;RU)' +
    '(OA;;RP;b8119fd0-04f6-4762-ab7a-4986c76b3f9a;;RU)' +
    '(OA;;RP;b8119fd0-04f6-4762-ab7a-4986c76b3f9a;;AU)' +
    '(OA;CIIO;RP;b7c69e6d-2cc7-11d2-854e-00a0c983f608;bf967aba-0de6-11d0-a285-00aa003049e2;ED)' +
    '(OA;CIIO;RP;b7c69e6d-2cc7-11d2-854e-00a0c983f608;bf967a9c-0de6-11d0-a285-00aa003049e2;ED)' +
    '(OA;CIIO;RP;b7c69e6d-2cc7-11d2-854e-00a0c983f608;bf967a86-0de6-11d0-a285-00aa003049e2;ED)' +
    '(OA;CIIO;WP;ea1b7b93-5e48-46d5-bc6c-4df4fda78a35;bf967a86-0de6-11d0-a285-00aa003049e2;PS)' +
    '(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;DD)' +
    '(OA;;CR;89e95b76-444d-4c62-991a-0facbeda640c;;ED)' +
    '(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)' +
    '(OA;;CR;89e95b76-444d-4c62-991a-0facbeda640c;;BA)' +
    '(OA;;CR;e2a36dc9-ae17-47c3-b58b-be34c55ba633;;S-1-5-32-557)' +
    '(OA;;CR;280f369c-67c7-438e-ae98-1d46f3c6f541;;AU)' +
    '(OA;;CR;ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501;;AU)' +
    '(OA;;CR;05c74c5e-4deb-43b4-bd9f-86664c2a7fd5;;AU)' +
    '(OA;;CR;1131f6ae-9c07-11d1-f79f-00c04fc2dcd2;;ED)' +
    '(OA;;CR;1131f6ae-9c07-11d1-f79f-00c04fc2dcd2;;BA)' +
    '(OA;CIIO;CRRPWP;91e647de-d96f-4b70-9557-d63ff4f3ccd8;;PS)' +
    '(OA;;CR;3e0f7e18-2c7a-4c10-ba82-4d926db99a3e;;CN)'
    'configuration' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'dMD' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'secret' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)'
    'msKds-ProvRootKey' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;EA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)'
    'groupPolicyContainer' = 'D:P(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;DA)' +
    '(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;EA)(A;CI;RPWPCCDCLCLOLORCWOWDSDDTSW;;;CO)' +
    '(A;CI;RPWPCCDCLCLORCWOWDSDDTSW;;;SY)(A;CI;RPLCLORC;;;AU)' +
    '(OA;CI;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;AU)(A;CI;LCRPLORC;;;ED)'
    'site' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)' +
    '(A;;RPLCLORC;;;AU)(A;;LCRPLORC;;;ED)'
    'pKICertificateTemplate' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'certificationAuthority' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'pKIEnrollmentService' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'cRLDistributionPoint' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'msPKI-PrivateKeyRecoveryAgent' = 'D:(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;DA)' +
    '(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)(A;;RPLCLORC;;;AU)'
    'msDFSR-ReplicationGroup' = 'D:(A;;RPLCLORC;;;AU)' +
    '(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;DA)(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;CO)' +
    '(A;;RPWPCRLCLOCCDCRCWDWOSDDTSW;;;SY)'
}

# Returns the DACL entries of an SDDL text. The creator (CO) and the domain of the groups of the
# forest root are the scanned domain unless told otherwise.
function ConvertFrom-FixtureSddl {
    param(
        [string] $Sddl,
        [string] $Creator = "$script:domainSid-512",
        [string] $RootSid = $script:domainSid
    )
    $alias = @{
        DA = "$script:domainSid-512"; DU = "$script:domainSid-513"; DC = "$script:domainSid-515"
        DD = "$script:domainSid-516"; CA = "$script:domainSid-517"; SA = "$RootSid-518"
        EA = "$RootSid-519"; RO = "$RootSid-498"; KA = "$script:domainSid-526"
        EK = "$RootSid-527"; CN = "$script:domainSid-522"; RS = "$script:domainSid-553"
        CO = $Creator; BA = 'S-1-5-32-544'; BU = 'S-1-5-32-545'; AO = 'S-1-5-32-548'
        PO = 'S-1-5-32-550'; RU = 'S-1-5-32-554'; SY = 'S-1-5-18'; PS = 'S-1-5-10'
        AU = 'S-1-5-11'; WD = 'S-1-1-0'; ED = 'S-1-5-9'
    }
    $bit = @{
        CC = 0x1; DC = 0x2; LC = 0x4; SW = 0x8; RP = 0x10; WP = 0x20; DT = 0x40; LO = 0x80
        CR = 0x100; SD = 0x10000; RC = 0x20000; WD = 0x40000; WO = 0x80000; GA = 0x10000000
    }
    $type = @{ A = 0; D = 1; OA = 5; OD = 6 }
    $flag = @{ OI = 1; CI = 2; NP = 4; IO = 8; ID = 16 }
    foreach ($match in [regex]::Matches($Sddl, '\(([^)]*)\)')) {
        $part = $match.Groups[1].Value -split ';'
        $mask = 0
        foreach ($code in [regex]::Matches($part[2], '..')) { $mask = $mask -bor $bit[$code.Value] }
        $flags = 0
        foreach ($code in [regex]::Matches($part[1], '..')) {
            $flags = $flags -bor $flag[$code.Value]
        }
        $sid = if ($part[5] -like 'S-1-*') { $part[5] } else { $alias[$part[5]] }
        $entry = @{ Type = $type[$part[0]]; Flags = $flags; Mask = $mask; Sid = $sid }
        if ($part[3]) { $entry.ObjectType = $part[3] }
        if ($part[4]) { $entry.InheritedObjectType = $part[4] }
        $entry
    }
}
