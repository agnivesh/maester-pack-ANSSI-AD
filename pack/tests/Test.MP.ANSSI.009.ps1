function Test-MtAnssiAdDcResourceDelegation {
    <#
    .SYNOPSIS
    ANSSI-AD-009: No domain controller should allow resource-based constrained delegation.

    .DESCRIPTION
    Fails when the computer account of a domain controller or read-only domain controller, or a
    krbtgt account, has the msDS-AllowedToActOnBehalfOfOtherIdentity attribute, whatever it
    holds: the accounts it allows can obtain tickets to it on behalf of any user. The pack does
    not parse the descriptor, so the allowed accounts are not listed.

    Maester does not collect the attribute, so the pack reads it, as the identity running
    Maester, named in the result. The test is skipped when the computers or domain controller
    entries are missing or empty, no domain controller is found, or the read fails.

    Corresponds to the ANSSI Active Directory checkpoint vuln_delegation_sourcedeleg.

    .EXAMPLE
    Test-MtAnssiAdDcResourceDelegation

    Returns $true when none allows it, $false when one does, $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdDcResourceDelegation
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.009',
        Title = 'No domain controller should allow resource-based constrained delegation',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'DomainController',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcResourceDelegation'

    $attribute = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    $categories = @('Computers', 'DomainControllers')
    $adState = Get-MtADDomainState -Categories $categories
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    $controllers = @()
    if (-not $reason) {
        $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
                -DomainController $adState.DomainControllers)
        if ($controllers.Count -eq 0) {
            $reason = 'No domain controller computer account was found in the collected data.'
        }
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                -Filter "($attribute=*)" -Attribute 'sAMAccountName' -BinaryAttribute $attribute)
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The resource-based delegations' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }

    $findings = @(Get-MtAnssiAdDcResourceDelegation -Row $rows -Controller $controllers)
    $note = Format-MtAnssiAdReadNote -Context $context `
        -Subject "The $($rows.Count) objects with $attribute"
    Write-Verbose "Privileged accounts with resource-based delegation: $($findings.Count)"
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $($controllers.Count) domain controllers, nor a krbtgt account, allows " +
            "resource-based constrained delegation. $note")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Type, Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Type'                    = { $_.Type }
            'Descriptor size (bytes)' = { $_.Size }
        })
    Add-MtTestResultDetail -Result (
        "$($findings.Count) privileged accounts allow resource-based constrained delegation. " +
        'The accounts their descriptor allows can obtain tickets to them on behalf of any user ' +
        'and take over the domain. The test does not list the accounts the descriptor allows: ' +
        "read them with the PrincipalsAllowedToDelegateToAccount property of Get-ADComputer or " +
        "Get-ADUser. $note" +
        "`n`n$table")
    return $false
}
