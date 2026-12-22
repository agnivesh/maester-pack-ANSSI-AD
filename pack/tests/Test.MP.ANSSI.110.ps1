function Test-MtAnssiAdPkiVersionOneTemplate {
    <#
    .SYNOPSIS
    Additional check 110: Non-privileged accounts should not be able to specify arbitrary subjects
    in version 1 certificate templates.

    .DESCRIPTION
    Fails when a principal outside the privileged set may enroll in a certificate template of
    schema version 1 that a CA publishes, that needs no approval, and that lets the requester name
    the certificate, such as the Web Server template of Windows. The requester gets a certificate
    in a name of their choice. A CA without the update of November 2024 (CVE-2024-49019, ESC15,
    "EKUwu") also accepts usages from the request for these templates, so that the certificate can
    be used to log on as any user. The directory does not show whether a CA has the update.

    A template whose certificate can be used to log on, or has no usage, is left to ANSSI-AD-003,
    and one for enrollment agents to check 105. A template that needs an approval, or that no CA
    publishes, is no finding: the result counts both.

    The privileged set and the way the pack reads the owners and permissions are those of
    ANSSI-AD-003. The test is skipped when nothing is found but a template, or a published name
    that matches no template, was not fully read.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPkiVersionOneTemplate

    Returns $true when no other principal may enroll in such a template, $false when one may, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.110.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.110',
        Title = 'Non-privileged accounts should not be able to specify arbitrary subjects in version 1 certificate templates',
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

    Write-Verbose 'Starting Test-MtAnssiAdPkiVersionOneTemplate'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    return Write-MtAnssiAdAddedTemplateVerdict -State $adState -Context $context `
        -Kind VersionOne -Text @{
        Scope = 'published version 1 certificate templates that let the requester name the ' +
        'certificate'
        Risk  = 'They give a certificate in a name that the requester chooses. A CA without the ' +
        'update of November 2024 (CVE-2024-49019) also lets the requester add a usage, so that ' +
        'the certificate can be used to log on as any user. Whether a CA has the update cannot ' +
        'be read from the directory.'
        Pass  = 'No principal outside the privileged set may enroll in the {0} published ' +
        'version 1 certificate templates that let the requester name the certificate.'
    }
}
