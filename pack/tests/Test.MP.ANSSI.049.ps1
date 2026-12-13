function Test-MtAnssiAdPrivilegedContainerPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-049: Only privileged principals should be able to link GPOs to privileged accounts.

    .DESCRIPTION
    Fails when a principal outside the privileged set can link a GPO to an organizational unit
    that holds a privileged account, at any depth, or to a site that holds a domain controller: it
    owns the object, has full control, or can change its permissions, its owner, all its
    attributes or gPLink.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object, or the list of privileged accounts that says what
    to check, was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_gpo_container_priv.

    .EXAMPLE
    Test-MtAnssiAdPrivilegedContainerPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdPrivilegedContainerPermission
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.049',
        Title = 'Only privileged principals should be able to link GPOs to privileged accounts',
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

    Write-Verbose 'Starting Test-MtAnssiAdPrivilegedContainerPermission'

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

    $domainDn = $context.NamingContext.Domain
    $account = @($context.Privileged.Account | ForEach-Object { [string]$_.DistinguishedName }) +
    @(Get-MtAnssiAdUnseenController -State $adState -DomainDn $domainDn)
    $unit = @(Get-MtAnssiAdParentContainer -DomainDn $domainDn -DistinguishedName $account |
            Where-Object { $_ -like 'OU=*' })
    $site = @(Get-MtAnssiAdPrivilegedSite -DomainController $adState.DomainControllers `
            -DomainDn $domainDn)
    $subject = 'The permissions of the organizational units and sites'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName ($unit + $site)
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $link = 'GenericAll', 'WriteDacl', 'WriteOwner', 'GenericWrite', 'GpLink'
    $rule = @(Get-MtAnssiAdAceRule | Where-Object { $_.Control -in $link })
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $read.Object -Rule $rule `
            -Level 2)
    Write-Verbose "Units: $($unit.Count), sites: $($site.Count), rights: $($findings.Count)"
    $gap = Format-MtAnssiAdControllerGap -NeedSite -DomainController $adState.DomainControllers
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = "$($read.Note) $($listObject.Note)".Trim()
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $context.ListGap, $gap, $listObject.Gap `
        -ReadNote $note -Grade 2 -Text @{
            Scope = 'organizational units and sites of privileged accounts'
            Risk  = 'A GPO linked there can run code as these accounts.'
        }
}
