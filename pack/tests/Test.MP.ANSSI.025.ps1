function Test-MtAnssiAdDpapiBackupKeyPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-025: Only privileged principals should control the DPAPI backup keys.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns a DPAPI backup key of the domain, or
    holds a dangerous right on it. The keys are the objects named BCKUPKEY below CN=System. With
    them, an attacker can decrypt the data that every user of the domain protects with DPAPI.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_dpapi.

    .EXAMPLE
    Test-MtAnssiAdDpapiBackupKeyPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.025.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.025',
        Title = 'Only privileged principals should control the DPAPI backup keys',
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

    Write-Verbose 'Starting Test-MtAnssiAdDpapiBackupKeyPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of the DPAPI backup keys'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -SearchBase "CN=System,$($context.NamingContext.Domain)" -Scope OneLevel
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    # Windows hides the class of these objects from ordinary readers, but never their names.
    $keys = @($read.Object | Where-Object { $_.DistinguishedName -like 'CN=BCKUPKEY*' })
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $keys `
            -Rule @(Get-MtAnssiAdObjectRule))
    Write-Verbose "DPAPI backup keys: $($keys.Count), dangerous rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $keys -Gap $read.Gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'DPAPI backup keys'
            Risk  = 'The keys decrypt what every user of the domain protects with DPAPI.'
        }
}
