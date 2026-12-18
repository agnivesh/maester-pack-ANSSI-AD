function Test-MtAnssiAdDcObsoleteOperatingSystem {
    <#
    .SYNOPSIS
    ANSSI-AD-007: Domain controllers should not run an obsolete operating system.

    .DESCRIPTION
    Fails when a domain controller or read-only domain controller runs a Windows version whose
    extended support has ended, so that Microsoft no longer publishes security updates for it.

    The end of support dates come from the Microsoft Lifecycle pages and are compared with the
    current date, so a version is reported from the day after its end date. A domain controller
    whose operating system is empty or unknown cannot be assessed: the test then fails when another
    controller is obsolete and is skipped otherwise. It is also skipped when a collection was not
    returned or no domain controller computer account is found.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dc_obsolete.

    .EXAMPLE
    Test-MtAnssiAdDcObsoleteOperatingSystem

    Returns $true when no domain controller runs an obsolete operating system, $false when one
    does, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.007.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.007',
        Title = 'Domain controllers should not run an obsolete operating system',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'infrastructure',
        ResourceType = 'DomainController',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'High',
        Mitre = 'T1210',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcObsoleteOperatingSystem'

    $today = (Get-Date).ToUniversalTime().Date
    $adState = Get-MtADDomainState -Categories (
        'Domain', 'Computers', 'DomainControllers', 'Configuration')
    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Computers', 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    if ($controllers.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'No domain controller computer account was found in the collected data.')
        return $null
    }

    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState
    $controllers = @($resolved.Controller)
    $entraNote = Format-MtAnssiAdEntraKerberosNote -Resolution $resolved
    $classified = Get-MtAnssiAdObsoleteDomainController -Controller $controllers -Today $today
    $obsolete = @($classified.Obsolete)
    $unknownCount = $classified.UnknownCount
    Write-Verbose "Obsolete: $($obsolete.Count), unknown operating system: $unknownCount"

    $unknownNote = "$unknownCount of $($controllers.Count) domain controller(s) have an empty or " +
        'unrecognized operating system and could not be assessed.'
    if ($obsolete.Count -eq 0 -and $unknownCount -gt 0) {
        $skip = (@($unknownNote, $entraNote) -ne '') -join ' '
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $skip
        return $null
    }
    if ($obsolete.Count -eq 0) {
        $pass = "None of the $($controllers.Count) domain controllers runs an obsolete " +
            'operating system.'
        return Write-MtAnssiAdListPass -State $adState -Result (
            (@($pass, $entraNote) -ne '') -join ' ')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($obsolete | Sort-Object -Property EndOfSupport, Name) `
        -Column ([ordered]@{
            'Domain controller' = { $_.Name }
            'Type'              = { $_.Type }
            'Operating system'  = { $_.OperatingSystem }
            'Support ended'     = { Format-MtAnssiAdDate $_.EndOfSupport }
        })
    $lead = "$($obsolete.Count) of $($controllers.Count) domain controllers run an operating " +
        'system for which Microsoft no longer publishes security updates. Any new vulnerability ' +
        'found in these systems stays exploitable.'
    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $result = (@($lead, $entraNote, $listNote) -ne '') -join ' '
    if ($unknownCount -gt 0) { $result += "`n`n$unknownNote" }
    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
