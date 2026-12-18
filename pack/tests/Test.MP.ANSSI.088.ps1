function Test-MtAnssiAdSchemaDefaultDescriptor {
    <#
    .SYNOPSIS
    ANSSI-AD-088: The default security descriptors of the main schema classes should be unchanged.

    .DESCRIPTION
    Fails when the defaultSecurityDescriptor of the class User, Group, Computer or
    Group-Policy-Container of the schema differs from the default that Microsoft documents. The
    descriptors are compared entry by entry, not as strings: the order of the entries and of
    the rights, the case and the aliases do not count, and neither do the owner, the group and
    the SACL. ANSSI lists this as a warning (point d'attention, grade 1), not as a vulnerability.

    Microsoft documents these defaults for Windows 2000 Server to Windows Server 2012, and no
    later release (Get-MtAnssiAdSchemaDefaultDescriptor). The test reads the schema version
    (objectVersion) and is skipped for a version without a documented default, such as the
    versions of Windows Server 2012 R2, 2016, 2019, 2022 and 2025: nothing is guessed.

    The pack reads the schema itself, as the identity running Maester, on the domain controller
    and with the TLS mode of Maester's connection; the result names it. A class that was not
    returned, has no value or has one that cannot be read is not assessed: the test fails with
    the count when another class differs, and is skipped otherwise.

    Corresponds to the ANSSI Active Directory warning warning_schema_default_sd.

    .EXAMPLE
    Test-MtAnssiAdSchemaDefaultDescriptor

    Returns $true when the four classes hold the documented defaults, $false when one differs,
    and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.088.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.088',
        Title = 'Default security descriptors of the main schema classes should be unchanged',
        Product = 'ad',
        Feature = 'directory-configuration',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdSchemaDefaultDescriptor'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $schema = [string]$adState.RootDSE.SchemaNamingContext
    $expected = Read-MtAnssiAdSchemaDefault -State $adState -SchemaNamingContext $schema
    if ($expected.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $expected.Reason
        return $null
    }
    $read = Read-MtAnssiAdObject -State $adState -Subject 'schema classes' -SearchBase $schema `
        -Filter ('(|(lDAPDisplayName=user)(lDAPDisplayName=group)(lDAPDisplayName=computer)' +
        '(lDAPDisplayName=groupPolicyContainer))') -RequireRow `
        -Attribute 'lDAPDisplayName', 'objectClass', 'defaultSecurityDescriptor'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $compared = Compare-MtAnssiAdSchemaClassDefault -Row $read.Row -Default $expected.Default
    Write-Verbose "Classes differing: $($compared.Finding.Count)"
    $gap = ''
    if ($compared.Unassessed.Count -gt 0) {
        $gap = "Not assessed: $($compared.Unassessed.Count) of the 4 classes " +
        "($($compared.Unassessed -join '; ')). "
    }
    $note = "$($gap.Trim()) $($expected.Note) $($read.Note)".Trim()
    if ($compared.Finding.Count -eq 0) {
        return Write-MtAnssiAdNoFindingVerdict -Gap $gap -Text (
            "The 4 classes hold the default security descriptors that Microsoft documents for " +
            "schema version $($expected.Version). $note")
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $compared.Finding -Column (
        [ordered]@{
            'Class'      = { $_.Class }
            'Difference' = {
                @(if ($_.Added) { "Added: $($_.Added -join ' ')" }
                    if ($_.Removed) { "Missing: $($_.Removed -join ' ')" }
                    if ($_.FlagChanged) { 'The protection flags differ.' }) -join ' '
            }
        })
    Add-MtTestResultDetail -Result (
        "$($compared.Finding.Count) of the 4 classes have a default security descriptor that " +
        'differs from the one that Microsoft documents for schema version ' +
        "$($expected.Version). New objects of these classes get the changed permissions. " +
        "$note`n`n$table")
    return $false
}
