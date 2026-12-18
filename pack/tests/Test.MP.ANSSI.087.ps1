function Test-MtAnssiAdAdminSdHolderProtected {
    <#
    .SYNOPSIS
    ANSSI-AD-087: AdminSDHolder should not inherit permissions.

    .DESCRIPTION
    Fails when the DACL of CN=AdminSDHolder,CN=System of the domain is not protected from
    inheritance: its security descriptor does not have the SE_DACL_PROTECTED flag (0x1000, which
    ANSSI calls DACL_PROTECTED). AdminSDHolder is the template whose permissions Active Directory
    copies to every protected account and group, so permissions it inherits from the System
    container reach all of them. ANSSI lists this as a warning (point d'attention, grade 2), not
    as a vulnerability.

    Maester does not collect security descriptors, so the pack reads this one itself, with the
    SD flags control set to the DACL, on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester; the result names that identity. The test is
    skipped when the object, its descriptor or the DACL in it was not returned, or when the
    descriptor is malformed.

    Corresponds to the ANSSI Active Directory warning warning_sd_adminsdholder_protec.

    .EXAMPLE
    Test-MtAnssiAdAdminSdHolderProtected

    Returns $true when AdminSDHolder does not inherit permissions, $false when it does, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.087.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.087',
        Title = 'AdminSDHolder should not inherit permissions',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdAdminSdHolderProtected'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $holder = 'CN=AdminSDHolder,CN=System,' + [string]$adState.RootDSE.DefaultNamingContext
    $read = Read-MtAnssiAdDaclProtection -State $adState -DistinguishedName $holder `
        -Subject 'permissions of AdminSDHolder'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    Write-Verbose "DACL of AdminSDHolder protected: $($read.Protected)"

    $safeName = Get-MtSafeMarkdown $holder
    if ($read.Protected) {
        Add-MtTestResultDetail -Result (
            "AdminSDHolder ($safeName) does not inherit permissions: its DACL is protected. " +
            $read.Note)
        return $true
    }
    Add-MtTestResultDetail -Result (
        "AdminSDHolder ($safeName) inherits permissions from its parent: the DACL_PROTECTED " +
        'flag is not set on it. Permissions of the System container then reach every account ' +
        'and group that AdminSDHolder protects. Set the flag so that inheritance is disabled, ' +
        "for example with LDP. $($read.Note)")
    return $false
}
