function Test-MtAnssiAdPkiEnrollmentAgentTemplate {
    <#
    .SYNOPSIS
    Additional check 105: Non-privileged accounts should not be able to enroll in enrollment agent
    templates (ESC3).

    .DESCRIPTION
    Fails when a principal outside the privileged set may enroll in a certificate template that a
    CA publishes, that needs no approval, and that gives a Certificate Request Agent certificate
    (1.3.6.1.4.1.311.20.2.1). The holder of such a certificate can request certificates in the
    name of other users, for any version 1 template and for any later template that asks for an
    enrollment agent, such as User and Machine, which log on to Windows (ESC3).

    The restrictions of enrollment agents are set in the registry of the CA, which the directory
    does not show. The result says so: it reports that the attack is possible, not that it works.
    A template that needs a manager approval or authorized signatures is no finding, and neither
    is one that no CA publishes: the result counts both.

    The privileged set and the way the pack reads the owners and permissions are those of
    ANSSI-AD-003. The test is skipped when nothing is found but a template, or a published name
    that matches no template, was not fully read.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPkiEnrollmentAgentTemplate

    Returns $true when no other principal may enroll in such a template, $false when one may, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.105.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.105',
        Title = 'Non-privileged accounts should not be able to enroll in enrollment agent templates (ESC3)',
        Product = 'ad',
        Feature = 'certificate-services',
        Area = 'privileged-access',
        ResourceType = 'Certificate',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1649',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdPkiEnrollmentAgentTemplate'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    return Write-MtAnssiAdAddedTemplateVerdict -State $adState -Context $context `
        -Kind EnrollmentAgent -Text @{
        Scope = 'published certificate templates that give an enrollment agent certificate'
        Risk  = 'The holder can request certificates in the name of other users. The ' +
        'restrictions of enrollment agents are in the registry of the CA and were not read, so ' +
        'the attack is possible, not proven.'
        Pass  = 'No principal outside the privileged set may enroll in the {0} published ' +
        'certificate templates that give an enrollment agent certificate.'
    }
}
