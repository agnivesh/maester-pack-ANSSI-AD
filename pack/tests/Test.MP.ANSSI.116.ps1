function Test-MtAnssiAdKeyCredentialLinkPermission {
    <#
    .SYNOPSIS
    Additional check 116: Only privileged principals should be able to write msDS-KeyCredentialLink.

    .DESCRIPTION
    Fails when a principal outside the privileged set can write msDS-KeyCredentialLink on user or
    computer accounts via domain, OU or container permissions, or directly on privileged accounts
    and domain controllers. An attacker with write access to msDS-KeyCredentialLink can add a
    Shadow Credential and authenticate as the target account via PKINIT.

    The test inspects the domain root, organizational units and containers (excluding group policy
    containers), plus the privileged accounts and domain controllers, and reports untrusted
    Owner, GenericAll, WriteDacl, WriteOwner, inheritable GenericWrite and inheritable
    KeyCredentialLink entries. It is skipped when nothing is found and required data could not
    be read or objects may be hidden.

    The pack reads the permissions itself as the identity running Maester; the result names that
    identity. This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdKeyCredentialLinkPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.116.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.116',
        Title = 'Only privileged principals should be able to write msDS-KeyCredentialLink',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdKeyCredentialLinkPermission'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Trusts', 'DomainControllers', 'Configuration')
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

    $read = Read-MtAnssiAdKeyCredentialAclObject -State $adState -Context $context
    if ($read.Reason -and @($read.Container).Count -eq 0 -and @($read.Target).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $finding = @(Get-MtAnssiAdKeyCredentialAclFinding -Context $context -Read $read)
    Write-Verbose ("Containers: $($read.Container.Count), targets: $($read.Target.Count), " +
        "findings: $($finding.Count)")
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = @($read.Reason) +
    @(Format-MtAnssiAdHiddenClassGap -Count $read.Hidden -Kind 'objects of the domain') +
    @($listObject.Gap) + @($context.ListGap)
    $note = "$($read.Note) $($context.ListNote) $($listObject.Note)".Trim()
    $risk = 'A principal with such a right can write msDS-KeyCredentialLink (Shadow ' +
    'Credentials) on user or computer accounts and authenticate as them via Kerberos PKINIT.'
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $finding `
        -Object (@($read.Container) + @($read.Target)) -Gap @($gap | Where-Object { $_ }) `
        -ReadNote $note -Grade 2 -Text @{
            Scope = 'containers and privileged accounts'
            Risk  = $risk
        }
}
