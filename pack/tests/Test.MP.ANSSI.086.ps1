function Test-MtAnssiAdReplicationRightPermission {
    <#
    .SYNOPSIS
    ANSSI-AD-086: Only privileged principals should hold replica installation and topology rights.

    .DESCRIPTION
    Fails when a principal outside the privileged set holds the extended right DS-Install-Replica
    (Add/Remove Replica In Domain) or DS-Replication-Manage-Topology (Manage Replication Topology)
    on the root of a naming context, directly or as an entry for all extended rights. These
    rights let their holder add a domain controller or change the replication topology. ANSSI
    lists this as a warning (point d'attention, grade 2, marked BETA) that may become a blocking
    point, not as a vulnerability.

    The roots and the principals that are expected are those of ANSSI-AD-027 (the domain, the
    configuration and schema partitions, and the DNS partitions of the domain controller), judged
    with the same privileged set and the same rules for what is not read. This test looks at
    two rights only, and not at owners: ANSSI-AD-027 judges the other rights on the same roots.

    The pack reads the owners and permissions itself, as the identity running Maester; the result
    names that identity. The test is skipped when nothing is found but a root was not fully read.

    Corresponds to the ANSSI Active Directory warning warning_sd_repl_perm.

    .EXAMPLE
    Test-MtAnssiAdReplicationRightPermission

    Returns $true when no other principal holds such a right, $false when one does, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.086.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.086',
        Title = 'Only privileged principals should hold replica installation and topology rights',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdReplicationRightPermission'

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
    # ANSSI grades this warning 2. Warnings use Medium, which Get-MtAnssiAdSeverity gives for 3.
    $mediumLevel = 3
    $rule = @(Get-MtAnssiAdReplicationRightRule)
    $roots = @(ConvertTo-MtAnssiAdRootPermission -Object $read.Object `
            -ObjectType @($rule.ObjectType | Where-Object { $_ }))
    $findings = @(Get-MtAnssiAdUntrustedRight -Context $context -Object $roots `
            -Rule $rule -Level $mediumLevel |
            Where-Object { $_.Control -ne 'Owner' })
    Write-Verbose "Naming contexts: $($read.Object.Count), rights: $($findings.Count)"
    return Write-MtAnssiAdPermissionVerdict -Context $context -Finding $findings `
        -Object $read.Object -Gap $gap -ReadNote $read.Note -Grade $mediumLevel -Text @{
            Scope = 'naming context roots'
            Risk  = 'The right lets its holder add a domain controller or change the replication.'
        }
}
