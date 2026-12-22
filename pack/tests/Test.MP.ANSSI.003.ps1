function Test-MtAnssiAdPkiTemplateSuppliedSubject {
    <#
    .SYNOPSIS
    ANSSI-AD-003: Non-privileged accounts should not be able to specify arbitrary subjects in
    logon certificates.

    .DESCRIPTION
    Fails when a principal outside the privileged set may enroll in a certificate template that
    lets the requester choose the name in the certificate, and whose certificates can be used to
    log on to Windows. Such a template gives a certificate for any user, administrators included.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_adcs_template_auth_enroll_with_name.

    .EXAMPLE
    Test-MtAnssiAdPkiTemplateSuppliedSubject

    Returns $true when no other principal may enroll in such a template, $false when one may, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.003.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.003',
        Title = 'Non-privileged accounts should not be able to specify arbitrary subjects in logon certificates',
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

    Write-Verbose 'Starting Test-MtAnssiAdPkiTemplateSuppliedSubject'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $read = Read-MtAnssiAdSuppliedSubject -State $adState -Context $context
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @($read.Finding)
    Write-Verbose "Templates judged: $($read.JudgedCount), rights to enroll: $($findings.Count)"
    $certain = @($findings | Where-Object {
            -not (Get-MtAnssiAdRightDoubt -Context $context -Row $_) })
    $note = (Get-MtAnssiAdPublicationNote -Finding $certain) +
    (Get-MtAnssiAdApprovalNote -Finding $certain)
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings -AllowNone `
        -Object $read.Object -Gap $read.Gap -ReadNote $read.Note -Grade 1 -Text @{
            Scope = 'certificate templates that let the requester name a logon certificate'
            Risk  = "They allow requesting a certificate in the name of any user.$note`n`n"
            Pass  = 'No principal outside the privileged set may enroll in the ' +
            "$($read.JudgedCount) certificate templates that let the requester name a " +
            'certificate used to log on.'
        }
}
