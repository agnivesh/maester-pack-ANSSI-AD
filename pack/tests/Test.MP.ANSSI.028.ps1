function Test-MtAnssiAdSchemaPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-028: Only privileged principals should control the schema.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns the schema container, a class or an
    attribute definition, or holds a dangerous right on it. Writing the default permissions of a
    class (defaultSecurityDescriptor) counts: they are given to every object of that class created
    afterwards.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_schema.

    .EXAMPLE
    Test-MtAnssiAdSchemaPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.028.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.028',
        Title = 'Only privileged principals should control the schema',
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

    Write-Verbose 'Starting Test-MtAnssiAdSchemaPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of the schema objects'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -SearchBase $context.NamingContext.Schema
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $rule = Get-MtAnssiAdObjectRule -Extra @{
        Control = 'WriteDefaultPermission'; Level = 1; Mask = 0x20
        ObjectType = '807a6d30-1669-11d0-a064-00aa006c33ed'
    }
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object -Rule $rule)
    Write-Verbose "Schema objects: $($read.Object.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $read.Gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'schema objects'
            Risk  = 'A change of the schema reaches every domain of the forest.'
        }
}
