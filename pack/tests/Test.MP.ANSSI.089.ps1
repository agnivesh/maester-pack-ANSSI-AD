function Test-MtAnssiAdSchemaDangerousSuperior {
    <#
    .SYNOPSIS
    ANSSI-AD-089: No schema class should allow creating users, computers, or GPOs under a
    computer object.

    .DESCRIPTION
    Fails when a class of the schema can be created below a computer object and lets objects of
    user, computer, groupPolicyContainer or one of their subclasses be created below it, so that
    such objects can be created below a computer object. Computer objects can create child
    objects by default. ANSSI gives CVE-2021-34470 as an example: ms-Exch-Storage-Group, derived
    from container, allows computer as a possible superior. ANSSI lists this as a warning (point
    d'attention, grade 2), not as a vulnerability.

    A class can be created below a parent when the class of the parent or one of its superclasses
    is a possible superior (possSuperiors or systemPossSuperiors) of the class or of one of its
    superclasses. Auxiliary classes give no possible superior. Defunct, abstract and auxiliary
    classes cannot have an object and are left out. The test follows the classes below the
    classes below computer too. msDS-GroupManagedServiceAccount, which Microsoft ships with
    computer among its possible superiors, is left out wherever it may be created below a computer
    object or below a class derived from computer; what can be created below it is judged on
    its own. The result says so.

    The pack reads the classSchema objects itself, as the identity running Maester, on the domain
    controller and with the TLS mode of Maester's connection; the result names it. The test is
    skipped when the classes cannot be read, and when it finds nothing but a class (superclasses
    not returned) or an object (hidden class, List Object mode) is not assessed.

    Corresponds to the ANSSI Active Directory warning warning_schema_posssuperiors.

    .EXAMPLE
    Test-MtAnssiAdSchemaDangerousSuperior

    Returns $true when no class is dangerous, $false when one is, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.089.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.089',
        Title = 'No schema class should allow creating users, computers, or GPOs under a computer object',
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

    Write-Verbose 'Starting Test-MtAnssiAdSchemaDangerousSuperior'

    $adState = Get-MtADDomainState -Categories @('Configuration')
    $read = Read-MtAnssiAdObject -State $adState -Subject 'classes of the schema' `
        -SearchBase ([string]$adState.RootDSE.SchemaNamingContext) -Class 'classSchema' `
        -RequireRow -Attribute 'lDAPDisplayName', 'objectClass', 'subClassOf', 'possSuperiors',
    'systemPossSuperiors', 'objectClassCategory', 'isDefunct'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $found = Find-MtAnssiAdSchemaClassBelowComputer -SchemaClass $read.Row
    if ($found.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$($found.Reason) $($read.Note)")
        return $null
    }
    $findings = @($found.Finding | Sort-Object -Property Class)
    Write-Verbose "Classes: $($read.Row.Count), dangerous: $($findings.Count)"

    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $text = Get-MtAnssiAdSchemaClassGap -Found $found -HiddenCount $read.Hidden.Count `
        -ListObjectGap $listObject.Gap
    $note = "$($text.Gap.Trim()) $($text.Default)$($read.Note) $($listObject.Note)".Trim()

    if ($findings.Count -eq 0) {
        return Write-MtAnssiAdNoFindingVerdict -Gap $text.Gap -Text (
            "None of the $($read.Row.Count) classes of the schema lets user, computer or group " +
            'policy objects be created below a computer object. A superior that the identity ' +
            "may not read is not reported by the directory and cannot be noticed. $note")
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -Column ([ordered]@{
            'Class'                    = { $_.Class }
            'Classes that can be made' = { $_.Target }
            'Shortest path'            = { $_.Path }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) schema classes allow user, computer or group policy objects to be " +
        'created below a computer object, which can create child objects by default. For ' +
        'ms-Exch-Storage-Group, apply the Exchange update for CVE-2021-34470; for ' +
        'ms-Exch-Protocol-Cfg-Shared-Server, see the page of this test; for another class, ' +
        "ask its creator. $note`n`n$table")
    return $false
}
