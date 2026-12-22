function Test-MtAnssiAdPkiOidGroupTemplate {
    <#
    .SYNOPSIS
    Additional check 103: Non-privileged accounts should not gain group permissions from a
    certificate template (ESC13).

    .DESCRIPTION
    Fails when a principal outside the privileged set may enroll in a certificate template that a
    CA publishes, that needs no approval, whose certificates can be used to log on, and that has
    an issuance policy linked to a group (msDS-OIDToGroupLink). A domain controller treats the
    holder of such a certificate as a member of the group when they log on with it, without
    being one (ESC13). The result names the groups and says whether they are in the privileged
    set, which makes the finding worse.

    A template that needs a manager approval or authorized signatures is no finding, and neither
    is one that no CA publishes: the result counts both. An issuance policy that is not found
    among the OID objects is taken as not linked, which is what the domain controller does. An
    OID object that hides its class, or a link that cannot be matched, is not assessed.

    The privileged set and the way the pack reads the owners and permissions are those of
    ANSSI-AD-003. The test is skipped when nothing is found but a template, an OID object, or a
    published name that matches no template, was not fully read.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdPkiOidGroupTemplate

    Returns $true when no other principal may enroll in such a template, $false when one may, and
    $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.103.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.103',
        Title = 'Non-privileged accounts should not gain group permissions from a certificate template (ESC13)',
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

    Write-Verbose 'Starting Test-MtAnssiAdPkiOidGroupTemplate'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    return Write-MtAnssiAdAddedTemplateVerdict -State $adState -Context $context `
        -Kind OidGroup -Text @{
        Scope = 'published certificate templates whose issuance policy is linked to a group'
        Risk  = 'The holder of a certificate of such a template is treated as a member of the ' +
        'group when logging on with it.'
        Pass  = 'No principal outside the privileged set may enroll in the {0} published ' +
        'certificate templates whose issuance policy is linked to a group.'
    }
}
