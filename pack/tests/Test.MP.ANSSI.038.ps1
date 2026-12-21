function Test-MtAnssiAdDomainUpdateRevision {
    <#
    .SYNOPSIS
    ANSSI-AD-038: Domain preparation should not be stuck at vulnerable revision 15.

    .DESCRIPTION
    Fails when the revision of the domain preparation (the revision attribute of
    CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System of the domain) is 15. The domain
    preparation of Windows Server 2016 sets revision 15 and grants the Key Admins and Enterprise
    Key Admins groups (RID 526 and 527) Full Control on the root of the domain, a path to take
    over the domain. Windows Server version 1709 and later bring revision 16, which narrows the
    grant to msDS-KeyCredentialLink.

    Maester does not collect this object, so the pack reads it itself, on the domain controller
    and with the TLS mode of Maester's connection, as the identity running Maester; the result
    names that identity. The test is skipped when the object or its revision cannot be read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_adupdate_bad.

    .EXAMPLE
    Test-MtAnssiAdDomainUpdateRevision

    Returns $true when the revision is not 15, $false when it is, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.038.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.038',
        Title = 'Domain preparation should not be stuck at vulnerable revision 15',
        Product = 'ad',
        Feature = 'domain-and-forest',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDomainUpdateRevision'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $base = 'CN=ActiveDirectoryUpdate,CN=DomainUpdates,CN=System,' +
    [string]$adState.RootDSE.DefaultNamingContext
    $read = Read-MtAnssiAdObject -State $adState -Subject 'domain preparation objects' `
        -SearchBase $base -Filter '(objectClass=*)' -Attribute 'revision' -RequireRow
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $text = [string]@($read.Row[0].Attribute['revision'])[0]
    $revision = 0
    if (-not [int]::TryParse($text, [ref]$revision)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "The revision of the domain preparation was not read. $($read.Note)")
        return $null
    }
    Write-Verbose "Domain preparation revision: $revision"

    if ($revision -ne 15) {
        Add-MtTestResultDetail -Result (
            "The domain preparation is at revision $revision, not 15. $($read.Note)")
        return $true
    }

    Add-MtTestResultDetail -Result (
        'The domain preparation is at revision 15, which grants Key Admins and Enterprise Key ' +
        'Admins Full Control on the root of the domain. Prepare the domain again with the adprep ' +
        "of Windows Server version 1709 or later to reach revision 16. $($read.Note)")
    return $false
}
