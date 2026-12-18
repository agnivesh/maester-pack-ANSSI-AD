function Test-MtAnssiAdDisplaySpecifierSysvol {
    <#
    .SYNOPSIS
    ANSSI-AD-090: Display specifiers should not point to scripts on SYSVOL or NETLOGON.

    .DESCRIPTION
    Fails when a context menu entry of a display specifier (adminContextMenu or
    shellContextMenu) runs a script from a share named SYSVOL or NETLOGON, on any server. Display
    specifiers extend the menus of the Active Directory consoles and run programs as each
    administrator who uses the menu; ANSSI asks to delete such scripts when they are not strictly
    needed. ANSSI lists this as a warning (point d'attention, grade 1), not as a vulnerability.
    Entries on other file shares are judged by ANSSI-AD-012.

    Each path of a command is judged on its own: one clear SYSVOL or NETLOGON path is a finding,
    whatever the other paths are. A path whose share starts with SYSVOL or NETLOGON and a space
    may be another share: when no other path is clear, it is counted as not assessed, so the
    test is skipped when it finds nothing else.

    The pack reads the display specifiers itself, as the identity running Maester, on the
    domain controller and with the TLS mode of Maester's connection; the result names it. The
    test is skipped when the display specifiers cannot be read, and when it finds nothing but an
    object hides its class or List Object mode is on.

    Corresponds to the ANSSI Active Directory warning warning_display_specifier_sysvol.

    .EXAMPLE
    Test-MtAnssiAdDisplaySpecifierSysvol

    Returns $true when no display specifier points to SYSVOL or NETLOGON, $false when one does,
    and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.090.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.090',
        Title = 'Display specifiers should not point to scripts on SYSVOL or NETLOGON',
        Product = 'ad',
        Feature = 'directory-configuration',
        Area = 'infrastructure',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDisplaySpecifierSysvol'

    $adState = Get-MtADDomainState -Categories @('Configuration')
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' `
        -SearchBase "CN=DisplaySpecifiers,$($adState.RootDSE.ConfigurationNamingContext)" `
        -Class 'displaySpecifier' -RequireRow `
        -Attribute 'name', 'objectClass', 'adminContextMenu', 'shellContextMenu'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $entries = @(Get-MtAnssiAdSysvolDisplaySpecifier -DisplaySpecifier $read.Row |
            Sort-Object -Property Location, Specifier, Command)
    $findings = @($entries | Where-Object { $_.Location -eq 'SYSVOL' })
    $unclear = @($entries | Where-Object { $_.Location -eq 'Unclear' })
    Write-Verbose "Display specifiers: $($read.Row.Count), on SYSVOL: $($findings.Count)"

    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = (Format-MtAnssiAdHiddenClassGap -Count $read.Hidden.Count `
            -Kind 'display specifiers') + $listObject.Gap
    if ($unclear.Count -gt 0) {
        $gap += "Not assessed: $($unclear.Count) context menu entries have a share that " +
        'may be SYSVOL or NETLOGON. '
    }
    $note = "$($gap.Trim()) $($read.Note) $($listObject.Note)".Trim()

    if ($findings.Count -eq 0) {
        return Write-MtAnssiAdNoFindingVerdict -Gap $gap -Text (
            "None of the $($read.Row.Count) display specifiers points to a script on SYSVOL or " +
            "NETLOGON. $note")
    }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $entries -Column ([ordered]@{
            'Display specifier' = { $_.Specifier }
            'Attribute'         = { $_.Attribute }
            'Program'           = { $_.Command }
            'Share'             = { if ($_.Location -eq 'SYSVOL') { 'SYSVOL or NETLOGON' }
                else { 'Not assessed' } }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) context menu entries of the display specifiers point to a script " +
        'on a SYSVOL or NETLOGON share. Display specifiers run programs as the administrators ' +
        "who use the menus, and ANSSI asks to delete the scripts that are not strictly needed. " +
        "$note`n`n$table")
    return $false
}
