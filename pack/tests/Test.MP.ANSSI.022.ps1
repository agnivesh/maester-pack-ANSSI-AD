function Test-MtAnssiAdAdminSdHolderPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-022: Only privileged principals should have dangerous rights on AdminSDHolder.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns AdminSDHolder or holds a dangerous
    right on it. Active Directory copies the permissions of this object to every account and group
    it protects, so such a right gives control of the administrators of the domain. The entries
    are judged as they apply to the users, computers and groups that receive them.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_adminsdholder.

    .EXAMPLE
    Test-MtAnssiAdAdminSdHolderPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.022.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.022',
        Title = 'Only privileged principals should have dangerous rights on AdminSDHolder',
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

    Write-Verbose 'Starting Test-MtAnssiAdAdminSdHolderPermission'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of AdminSDHolder'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName "CN=AdminSDHolder,CN=System,$($context.NamingContext.Domain)"
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @(Get-MtAnssiAdTemplateRight -Context $context -Object $read.Object)
    Write-Verbose "Dangerous rights on AdminSDHolder: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'AdminSDHolder objects'
            Risk  = 'Active Directory copies them to every protected account and group.'
        }
}
