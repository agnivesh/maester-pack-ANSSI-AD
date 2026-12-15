function Test-MtAnssiAdKdsRootKeyPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-026: Only privileged principals should control the KDS root keys.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a root key of the Key Distribution
    Service (KDS) or the container of the keys, holds a dangerous right on it, or has the right
    that protects the key itself. The passwords of group managed service accounts (gMSA) are
    derived from these keys. The key (msKds-RootKeyData) is a confidential attribute: the control
    access right on it is reported, whoever holds the read right that reading it takes as well.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_gmsa_keys.

    .EXAMPLE
    Test-MtAnssiAdKdsRootKeyPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.026.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.026',
        Title = 'Only privileged principals should control the KDS root keys',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdKdsRootKeyPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of the KDS root keys'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -SearchBase ("CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," +
            $context.NamingContext.Configuration)
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    # The key data itself, and the class of the keys, which covers every attribute of a key.
    $keyData = '26627c27-08a2-0a40-a1b1-8dce85b42993', 'aa02fd41-17e0-4f18-8687-b2239649736b'
    $rule = Get-MtAnssiAdObjectRule -Extra @(foreach ($type in $keyData) {
            @{ Control = 'ReadKeyData'; Level = 1; Mask = 0x100; ObjectType = $type }
        })
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object -Rule $rule)
    Write-Verbose "KDS objects: $($read.Object.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $read.Gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'KDS root keys and their container'
            Risk  = 'The passwords of the gMSAs of the forest are derived from these keys.'
        }
}
