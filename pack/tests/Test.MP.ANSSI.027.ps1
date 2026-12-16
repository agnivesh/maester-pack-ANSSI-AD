function Test-MtAnssiAdNamingContextPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-027: Only privileged principals should control the naming context roots.

    .DESCRIPTION
    Fails when a principal outside the privileged set owns the root of the domain, the
    Configuration or Schema partition, or a DNS partition of the domain or forest, or holds a
    dangerous right on it. The right to replicate the secrets of the domain
    (DS-Replication-Get-Changes-All) is one of them.

    The privileged set holds the members of ANSSI's privileged groups, nested ones included, these
    groups, and the principals to which Windows gives rights by default (Get-MtAnssiAdTrustedSid).
    A right that may belong to an administrator missing from an incomplete list is named, and the
    test is then skipped, unless it finds another right for certain
    (Write-MtAnssiAdPermissionVerdict).

    The pack reads the owners and permissions itself, with the SD flags control set to owner,
    group and DACL, as the identity running Maester; the result names that identity. The test is
    skipped when nothing is found but an object was not fully read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_permissions_naming_context.

    .EXAMPLE
    Test-MtAnssiAdNamingContextPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.027.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.027',
        Title = 'Only privileged principals should control the naming context roots',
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

    Write-Verbose 'Starting Test-MtAnssiAdNamingContextPermission'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Users', 'Computers', 'Groups', 'Trusts')
    $context = Get-MtAnssiAdPermissionContext -State $adState
    if ($context.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $context.Reason
        return $null
    }

    $subject = 'The permissions of the naming context roots'
    $read = Read-MtAnssiAdPermission -State $adState -Subject $subject `
        -DistinguishedName $context.NamingContext.Held
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $gap = @()
    if ($context.NamingContext.NotHeld.Count -gt 0) {
        $names = @($context.NamingContext.NotHeld | ForEach-Object { Get-MtSafeMarkdown $_ })
        $gap = @('These DNS partitions were not assessed, because they do not exist or are on ' +
            "other domain controllers, which this one does not hold: $($names -join '; ').")
    }
    # The DNS partitions hold no account, group, GPO or site that a right could be passed on to,
    # so only the classless rules are kept, plus CreateChild and Replication: a DNS partition
    # root is a domainDNS naming context root, so a direct Replication grant on it matters,
    # while an inherit-only grant scoped to a descendant class still does not match.
    $head = $context.NamingContext
    $root, $zone = $read.Object.Where({
            $_.DistinguishedName -in $head.Domain, $head.Configuration, $head.Schema }, 'Split')
    $general = @(Get-MtAnssiAdAceRule |
            Where-Object { $null -eq $_.Class -or $_.Control -in 'CreateChild', 'Replication' })
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $root) +
    @(Get-MtAnssiAdUntrustedRight -Context $context -Object $zone -Rule $general)
    Write-Verbose "Naming contexts: $($read.Object.Count), rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $gap -ReadNote $read.Note -Grade 1, 2 -Text @{
            Scope = 'naming context roots'
            Risk  = 'Such a right can give control of the whole partition.'
        }
}
