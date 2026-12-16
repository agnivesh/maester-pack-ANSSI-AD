function Test-MtAnssiAdPrivilegedGpoPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-030: Only privileged principals should control the GPOs that apply to privileged
    accounts.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a group policy object (GPO) that
    applies to a privileged account, or holds a dangerous right on it. Whoever can change such a
    GPO can run code in the session of an administrator or on a domain controller.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object, or the list of privileged accounts that says what
    to check, was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_gpo_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedGpoPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.030.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.030',
        Title = 'Only privileged principals should control the GPOs of privileged accounts',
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

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedGpoPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'DomainControllers',
        'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $missing = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }
    $read = Read-MtAnssiAdGpoPermission -State $adState -Context $context
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    # On a GPO, every extended right only adds applying the policy, which is no control of it.
    $rule = @(Get-MtAnssiAdAceRule | Where-Object { $_.Control -ne 'AllExtendedRights' })
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object -Rule $rule `
            -Level 1)
    $objectByDn = @{}
    foreach ($gpoObject in $read.Object) { $objectByDn[[string]$gpoObject.DistinguishedName] = $gpoObject }
    foreach ($finding in $findings) {
        $finding | Add-Member -NotePropertyName AppliesTo `
            -NotePropertyValue ([string[]]@($objectByDn[[string]$finding.DistinguishedName].AppliesTo |
                    Where-Object { $_ })) -Force
    }
    Write-Verbose "GPOs: $($read.Object.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap (@($read.Gap) + $context.ListGap) -ReadNote $read.Note `
        -Grade 1 -Text @{
            Scope = 'GPOs that apply to privileged accounts'
            Risk  = 'A change of such a GPO runs code as these accounts or on their computers.'
        }
}
