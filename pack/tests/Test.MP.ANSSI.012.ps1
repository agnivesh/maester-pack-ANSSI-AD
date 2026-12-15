function Test-MtAnssiAdDisplaySpecifierScript {
    <#
    .SYNOPSIS
    ANSSI-AD-012: Display specifiers should not run programs from file servers outside SYSVOL.

    .DESCRIPTION
    Fails when a context menu entry of a display specifier (adminContextMenu or
    shellContextMenu) runs a program from a file share other than SYSVOL or NETLOGON of the
    domain, the forest root domain or a domain controller. Whoever can change that program runs
    code as each administrator who uses the menu. Entries on SYSVOL or NETLOGON are listed.

    The pack reads the display specifiers itself, as the identity running Maester, on the
    domain controller and with the TLS mode of Maester's connection; the result names it. The
    test is skipped when the domain, the domain controllers or the display specifiers cannot be
    read, and when it finds nothing but an object hides its class or List Object mode is on.

    Corresponds to the ANSSI Active Directory checkpoint vuln_display_specifier.

    .EXAMPLE
    Test-MtAnssiAdDisplaySpecifierScript

    Returns $true when no display specifier runs a program from a file server outside SYSVOL,
    $false when one does, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.012.md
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

    $adState = Get-MtADDomainState -Categories @('Domain', 'DomainControllers', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'DomainControllers'
    if (-not $reason) {
        $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'DomainControllers'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    $read = Read-MtAnssiAdObject -State $adState -Subject 'display specifiers' `
        -SearchBase "CN=DisplaySpecifiers,$($adState.RootDSE.ConfigurationNamingContext)" `
        -Class 'displaySpecifier' -RequireRow `
        -Attribute 'name', 'objectClass', 'adminContextMenu', 'shellContextMenu'
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $count = $read.Row.Count
    $servers = Get-MtAnssiAdSysvolServer -Domain $adState.Domain `
        -DomainController $adState.DomainControllers
    $entries = @(Get-MtAnssiAdDisplaySpecifierScript -DisplaySpecifier $read.Row `
            -TrustedServer $servers |
            Sort-Object -Property Location, Specifier, Command)
    $findings = @($entries | Where-Object { $_.Location -eq 'File server' })
    Write-Verbose "Display specifiers: $count, file server programs: $($findings.Count)"
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $entries -Column ([ordered]@{
            'Display specifier' = { $_.Specifier }
            'Attribute'         = { $_.Attribute }
            'Program'           = { $_.Command }
            'Location'          = { $_.Location }
        })

    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $gap = (Format-MtAnssiAdHiddenClassGap -Count $read.Hidden.Count `
            -Kind 'display specifiers') + $listObject.Gap
    $note = "$($gap.Trim()) $($read.Note) $($listObject.Note)".Trim()
    if ($findings.Count -eq 0) {
        $result = "None of the $count display specifiers runs a program from a file server " +
        "outside SYSVOL. $note"
        if ($entries.Count -gt 0) {
            $result += " $($entries.Count) context menu entries run one from SYSVOL or " +
            "NETLOGON: check that each one is still needed.`n`n$table"
        }
        return Write-MtAnssiAdNoFindingVerdict -Text $result -Gap $gap
    }

    Add-MtTestResultDetail -Result (
        "$($findings.Count) context menu entries of the display specifiers run a program from a " +
        'file server outside SYSVOL. Whoever can change those programs runs code as the ' +
        "administrators who use the menus. $note`n`n$table")
    return $false
}
