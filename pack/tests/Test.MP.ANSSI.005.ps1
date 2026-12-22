function Test-MtAnssiAdCriticalObjectAvailable {
    <#
    .SYNOPSIS
    ANSSI-AD-005: Core Active Directory objects required for security auditing should be readable.

    .DESCRIPTION
    Fails when AdminSDHolder, the Administrator (RID 500) or krbtgt (RID 502) account, Domain
    Admins (RID 512) or, in the forest root domain, Schema Admins (RID 518) or Enterprise Admins
    (RID 519) cannot be found, or its owner and DACL cannot be read, by the identity that runs
    Maester. ANSSI notes that this is not a vulnerability by itself: it shows that permissions of
    these objects were changed, and that any analysis of who controls the domain is incomplete.

    The pack reads the objects itself, with the SD flags control set to owner, group and DACL,
    on the domain controller and with the TLS mode of Maester's connection, as the identity
    running Maester; the result names that identity. The test is skipped when the domain, its
    SID or the RootDSE was not read, or a search failed.

    Corresponds to the ANSSI Active Directory checkpoint vuln_critical_objects.

    .EXAMPLE
    Test-MtAnssiAdCriticalObjectAvailable

    Returns $true when every object is found and its permissions read, $false when one is not,
    and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.005.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.005',
        Title = 'Core Active Directory objects required for security auditing should be readable',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1222.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdCriticalObjectAvailable'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $read = Read-MtAnssiAdCriticalObject -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $findings = @($read.Row | Where-Object { $_.Problem })
    Write-Verbose "Critical objects: $(@($read.Row).Count), not readable: $($findings.Count)"
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "Every critical object was found and its owner and permissions read. $($read.Note)")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -Column ([ordered]@{
            'Object'             = { $_.Object }
            'Distinguished name' = { $_.DistinguishedName }
            'Problem'            = { $_.Problem }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) critical objects cannot be found or their permissions read by the " +
        'identity that read the directory, so the analysis of who controls the domain is ' +
        "incomplete. ANSSI notes that this shows changed permissions. $($read.Note)`n`n$table")
    return $false
}
