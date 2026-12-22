function Test-MtAnssiAdPkiAnyPurposeTemplate {
    <#
    .SYNOPSIS
    Additional check 104: Non-privileged accounts should not be able to enroll in any-purpose
    certificate templates (ESC2).

    .DESCRIPTION
    Fails when a principal outside the privileged set may enroll in a certificate template that a
    CA publishes, that needs no approval, and whose certificates can be used for any purpose:
    the template has no extended key usage or the Any Purpose usage, and the requester does not
    name the certificate. Such a certificate can be used to log on as its owner, to sign code or
    to authenticate a server, and, when the template also makes it a CA certificate
    (CT_FLAG_IS_CA, 0x80 in the flags attribute), to issue certificates (ESC2).

    The case in which the requester names the certificate is ANSSI-AD-003, which reports it, so
    this test leaves it out. A template that needs a manager approval or authorized signatures
    is no finding, and neither is one that no CA publishes: the result counts both.

    The privileged set and the way the pack reads the owners and permissions are those of
    ANSSI-AD-003. The test is skipped when nothing is found but a template, or a published name
    that matches no template, was not fully read.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPkiAnyPurposeTemplate

    Returns $true when no other principal may enroll in such a template, $false when one may, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.104.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.104',
        Title = 'Non-privileged accounts should not be able to enroll in any-purpose certificate templates (ESC2)',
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

    Write-Verbose 'Starting Test-MtAnssiAdPkiAnyPurposeTemplate'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    return Write-MtAnssiAdAddedTemplateVerdict -State $adState -Context $context `
        -Kind AnyPurpose -Text @{
        Scope = 'published certificate templates that give a certificate for any purpose'
        Risk  = 'They give a certificate that can be used for any purpose, to log on as the ' +
        'requester, and, when the template makes it a CA certificate, to issue certificates.'
        Pass  = 'No principal outside the privileged set may enroll in the {0} published ' +
        'certificate templates that give a certificate for any purpose.'
    }
}
