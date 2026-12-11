function Test-MtAnssiAdDisplaySpecifierScript {
    <#
    .SYNOPSIS
    ANSSI-AD-012: Display specifiers should not run programs from file servers outside SYSVOL.

    .DESCRIPTION
    Fails when a context menu entry of a display specifier (adminContextMenu or
    shellContextMenu) runs a program from a file share other than SYSVOL or NETLOGON. Display
    specifiers extend the menus of the Active Directory consoles for the whole forest, so whoever
    can change that program runs code as each administrator who uses the menu. Entries that run a
    program from SYSVOL or NETLOGON are listed but do not fail the test.

    Maester does not collect display specifiers, so the pack reads them itself from the
    configuration partition, on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester; the result names that identity.

    The test is skipped when the display specifiers cannot be read or none is found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_display_specifier.

    .EXAMPLE
    Test-MtAnssiAdDisplaySpecifierScript

    Returns $true when no display specifier runs a program from a file server outside SYSVOL,
    $false when one does, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdDisplaySpecifierScript
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.012',
        Title = 'Display specifiers should not run programs from file servers outside SYSVOL',
        Product = 'ad',
        Feature = 'directory-configuration',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDisplaySpecifierScript'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' `
        -SearchBase "CN=DisplaySpecifiers,$($adState.RootDSE.ConfigurationNamingContext)" `
        -Filter '(objectClass=displaySpecifier)' `
        -Attribute 'name', 'adminContextMenu', 'shellContextMenu' -RequireRow
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $count = @($read.Row).Count
    $entries = @(Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $read.Row |
            Sort-Object -Property Location, Specifier, Command)
    $findings = @($entries | Where-Object { $_.Location -eq 'File server' })
    Write-Verbose "Display specifiers: $count, file server programs: $($findings.Count)"
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $entries -Column ([ordered]@{
            'Display specifier' = { $_.Specifier }
            'Attribute'         = { $_.Attribute }
            'Program'           = { $_.Command }
            'Location'          = { $_.Location }
        })

    if ($findings.Count -eq 0) {
        $result = "None of the $count display specifiers runs a program from a file server " +
        "outside SYSVOL. $($read.Note)"
        if ($entries.Count -gt 0) {
            $result += " $($entries.Count) context menu entries run one from SYSVOL or " +
            "NETLOGON: check that each one is still needed.`n`n$table"
        }
        Add-MtTestResultDetail -Result $result
        return $true
    }

    Add-MtTestResultDetail -Result (
        "$($findings.Count) context menu entries of the display specifiers run a program from a " +
        'file server outside SYSVOL. Whoever can change those programs runs code as the ' +
        "administrators who use the menus. $($read.Note)`n`n$table")
    return $false
}
