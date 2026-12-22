function Test-MtAnssiAdPkiAuthorityControl {
    <#
    .SYNOPSIS
    ANSSI-AD-001: Only privileged principals should control the certification authority objects.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a certificate container or an object of
    a certification authority (CA) in the Configuration partition, or holds a right that allows
    adding or replacing a CA. The Cert Publishers group on the AIA and CDP containers and their
    descendants and on the CA objects below CN=Certification Authorities, and the server of a CA
    on the objects of that CA alone, are expected to have rights there.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_adcs_control.

    .EXAMPLE
    Test-MtAnssiAdPkiAuthorityControl

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.001.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.001',
        Title = 'Only privileged principals should control the certification authority objects',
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

    Write-Verbose 'Starting Test-MtAnssiAdPkiAuthorityControl'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $read = Read-MtAnssiAdPkiAssessment -State $adState -Context $context
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @($read.Finding)
    Write-Verbose "PKI objects: $($read.Object.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $read.Gap -ReadNote $read.Note -Grade 1 -Text @{
            Scope = 'certificate containers and CA objects'
            Risk  = 'An attacker with these rights can add a rogue CA or publish ' +
            'malicious templates trusted by the forest.'
        }
}
