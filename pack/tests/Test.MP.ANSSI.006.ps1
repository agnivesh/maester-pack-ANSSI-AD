function Test-MtAnssiAdDcInconsistentAttribute {
    <#
    .SYNOPSIS
    ANSSI-AD-006: Domain controller computer accounts should have consistent attributes.

    .DESCRIPTION
    Fails when a domain controller computer account does not have the attributes a domain
    controller has by default.

    A writable domain controller must have the SERVER_TRUST_ACCOUNT and TRUSTED_FOR_DELEGATION
    flags in userAccountControl and a writable domain controller entry of the configuration
    partition that points to its computer account. A read-only domain controller must have the
    PARTIAL_SECRETS_ACCOUNT, TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION and WORKSTATION_TRUST_ACCOUNT
    flags and no writable entry. A read-only domain controller without an entry (a staged account)
    is not reported.

    The test is skipped when the computers or the domain controller entries were not read or are
    empty, or when no domain controller is found. It is also skipped, with their number, when no
    problem is found but some computer accounts have a userAccountControl value that was not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dc_inconsistent_uac.

    .EXAMPLE
    Test-MtAnssiAdDcInconsistentAttribute

    Returns $true when every domain controller is consistent, $false when one is not, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.006.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.006',
        Title = 'Domain controller computer accounts should have consistent attributes',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'infrastructure',
        ResourceType = 'DomainController',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcInconsistentAttribute'
    $categories = @('Computers', 'DomainControllers')
    $adState = Get-MtADDomainState -Categories (@('Domain', 'Configuration') + $categories)
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    if (-not $reason -and $controllers.Count -eq 0) {
        $reason = 'No domain controller computer account was found in the collected data.'
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState
    $controllers = @($resolved.Controller)
    $entraNote = Format-MtAnssiAdEntraKerberosNote -Resolution $resolved
    # A computer whose userAccountControl was not read can hide a domain controller flag.
    $unread = Get-MtAnssiAdUnreadAccountControlCount -Account $adState.Computers
    $unreadText = "$unread of $(@($adState.Computers).Count) computer accounts could not be " +
    'assessed: their userAccountControl attribute was not read.'
    $problems = @(Get-MtAnssiAdDcInconsistency -Controller $controllers)
    Write-Verbose "Inconsistencies: $($problems.Count), computers not assessed: $unread"

    if ($problems.Count -eq 0 -and $unread -gt 0) {
        $skip = (@($unreadText, $entraNote) -ne '') -join ' '
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $skip
        return $null
    }
    if ($problems.Count -eq 0) {
        $pass = "All $($controllers.Count) domain controller computer accounts have the " +
            'expected attributes.'
        return Write-MtAnssiAdListPass -State $adState -Result (
            (@($pass, $entraNote) -ne '') -join ' ')
    }

    $affected = @($problems | Select-Object -ExpandProperty Name -Unique).Count
    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($problems | Sort-Object -Property Name, Problem) `
        -Column ([ordered]@{
            'Domain controller' = { $_.Name }
            'Type'              = { $_.Type }
            'Problem'           = { $_.Problem }
        })
    $lead = "$affected of $($controllers.Count) domain controller computer accounts have " +
        'inconsistent attributes. They can come from a manual or software-induced ' +
        'misconfiguration, or reveal malicious activity.'
    $head = (@($lead, $(if ($unread -gt 0) { $unreadText }), $entraNote,
            (Get-MtAnssiAdListObjectNote -State $adState)) -ne '') -join ' '
    Add-MtTestResultDetail -Result "$head`n`n$table"
    return $false
}
