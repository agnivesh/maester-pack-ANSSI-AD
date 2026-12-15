function Test-MtAnssiAdPkiTemplatePermission {
    <#
    .SYNOPSIS
    ANSSI-AD-002: Only privileged principals should be able to change certificate templates.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a certificate template or can change
    it. Whoever can change a template can make a CA issue a certificate for any user. The finding
    is level 1 for a template that a CA publishes, and level 2 for the others. The right to enroll
    is the subject of ANSSI-AD-003.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_adcs_template_control.

    .EXAMPLE
    Test-MtAnssiAdPkiTemplatePermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.002.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.002',
        Title = 'Only privileged principals should be able to change certificate templates',
        Product = 'ad',
        Feature = 'certificate-services',
        Area = 'privileged-access',
        ResourceType = 'Certificate',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1649',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPkiTemplatePermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $read = Read-MtAnssiAdTemplatePermission -State $adState `
        -ConfigurationDn $context.NamingContext.Configuration
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $rights = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object)
    $findings = @(Get-MtAnssiAdTemplateFinding -Row $rights `
            -EnrollmentService $read.EnrollmentService)
    Write-Verbose "Templates: $($read.Object.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings -AllowNone `
        -Object $read.Object -Gap $read.Gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'certificate templates'
            Risk  = 'A changed template can give a certificate for any user of the forest.'
        }
}
