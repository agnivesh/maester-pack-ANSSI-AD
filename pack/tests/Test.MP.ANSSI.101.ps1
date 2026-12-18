function Test-MtAnssiAdDmsaPermission {
    <#
    .SYNOPSIS
    Additional check 101: Only privileged principals should be able to create or control a dMSA.

    .DESCRIPTION
    Fails when a principal outside the privileged set can create a delegated managed service
    account (dMSA, Windows Server 2025) in an organizational unit, a container or the domain root,
    or controls an existing dMSA. Whoever can write msDS-ManagedAccountPrecededByLink and
    msDS-DelegatedMSAState on a dMSA can make it the successor of any account ("BadSuccessor",
    Akamai, May 2025); the creator of an object controls it. Microsoft's update of August 2025
    (CVE-2025-53779) makes the key distribution center refuse a one-sided link: after it the
    attacker also needs control over the account.

    The severity is High when a domain controller runs Windows Server 2025 or the operating system
    of one was not read, and Medium when all were read and none does (Get-MtAnssiAdDmsaSeverity).

    The places are those where the schema lets a dMSA be created (Read-MtAnssiAdDmsaSchema). The
    rights are the right to create child objects for all classes or for the dMSA class, full
    control, changing the permissions or the owner, being the owner and, on a dMSA, writing all
    attributes or either of the two attributes. The principals that are expected are those of
    ANSSI-AD-027. The test passes, with the reason in its result, when the schema has no dMSA
    class. It is skipped when nothing is found and an object was not read or may be hidden.

    The pack reads the schema and the permissions itself, as the identity running Maester; the
    result names that identity. This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdDmsaPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.101.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.101',
        Title = 'Only privileged principals should be able to create or control a dMSA',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDmsaPermission'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration', 'DomainControllers')
    $schema = Read-MtAnssiAdDmsaSchema -State $adState
    if ($schema.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $schema.Reason
        return $null
    }
    if (-not $schema.Present) {
        Add-MtTestResultDetail -Result ('Not applicable: the schema has no class ' +
            "msDS-DelegatedManagedServiceAccount, so no dMSA can exist. $($schema.Note)")
        return $true
    }
    $context = Get-MtAnssiAdPermissionContext -State $adState
    $read = $null
    if (-not $context.Reason) {
        $read = Read-MtAnssiAdDmsaObject -State $adState -Context $context -Schema $schema
    }
    $reason = @($context.Reason, $read.Reason | Where-Object { $_ })[0]
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    return Write-MtAnssiAdDmsaVerdict -State $adState -Context $context -Schema $schema `
        -Read $read
}
