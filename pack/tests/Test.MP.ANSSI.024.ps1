function Test-MtAnssiAdDfsrSysvolPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-024: Only privileged principals should control the DFSR settings of SYSVOL.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns an object that drives the DFSR
    replication of SYSVOL, or holds a dangerous right on it: the replication group with its
    topology, members and content, and the settings below the account of each domain controller.
    The right to create child objects counts, since it allows adding a member to the group.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_dfsr_sysvol.

    .EXAMPLE
    Test-MtAnssiAdDfsrSysvolPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.024.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.024',
        Title = 'Only privileged principals should control the DFSR settings of SYSVOL',
        Product = 'ad',
        Feature = 'replication',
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

    Write-Verbose 'Starting Test-MtAnssiAdDfsrSysvolPermission'

    $adState = Get-MtADDomainState `
        -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'DomainControllers',
        'Configuration')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $missing = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }
    $all = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $all -State $adState
    $controllers = @($resolved.Controller)
    $entraNote = Format-MtAnssiAdEntraKerberosNote -Resolution $resolved
    $read = Read-MtAnssiAdDfsrPermission -State $adState -DomainDn $context.NamingContext.Domain `
        -Controller $controllers
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            (@($read.Reason, $entraNote) -ne '') -join ' ')
        return $null
    }

    $rights = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object `
            -Rule @(Get-MtAnssiAdObjectRule -ServiceObject; Get-MtAnssiAdDfsrRule))
    $findings = @(Select-MtAnssiAdOwnDfsrRight -Row $rights -Controller $controllers)
    Write-Verbose "DFSR objects: $($read.Object.Count), dangerous rights: $($findings.Count)"
    $note = (@($read.Note, $entraNote) -ne '') -join ' '
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $read.Gap -ReadNote $note -Grade 1, 2 -Text @{
            Scope = 'DFSR objects of SYSVOL'
            Risk  = 'They allow changing the policies and scripts that every domain member runs.'
        }
}
