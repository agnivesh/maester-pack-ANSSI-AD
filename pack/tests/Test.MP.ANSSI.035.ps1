function Test-MtAnssiAdTrustDomainNotFiltered {
    <#
    .SYNOPSIS
    ANSSI-AD-035: Outbound domain trust relationships should be filtered (quarantined).

    .DESCRIPTION
    Reports outbound or bidirectional trusts to Windows domains outside of the forest without
    quarantine (QUARANTINED_DOMAIN, 0x4). Trusts within the forest, forest trusts and MIT or DCE
    realm trusts are not evaluated. A trust without a direction, type or attributes is not
    assessed: the test fails when another trust is reported, and is skipped otherwise.

    Corresponds to the ANSSI Active Directory checkpoint vuln_trusts_domain_notfiltered.

    .EXAMPLE
    Test-MtAnssiAdTrustDomainNotFiltered

    Returns $true when no outbound trust is unfiltered, else $false; $null when skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.035.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.035',
        Title = 'Outbound domain trust relationships should be filtered (quarantined)',
        Product = 'ad',
        Feature = 'trusts',
        Area = 'access-control',
        ResourceType = 'Trust',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1134.005',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdTrustDomainNotFiltered'

    $directionOutbound = 0x2
    $typeDownlevel = 1
    $typeUplevel = 2
    $quarantinedDomain = 0x4
    $forestTransitive = 0x8
    $withinForest = 0x20
    $filteredOrOutOfScope = $quarantinedDomain -bor $forestTransitive -bor $withinForest

    $adState = Get-MtADDomainState -Categories @('Trusts', 'Configuration')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Trusts'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $trusts = @($adState.Trusts)
    $unread = @(Get-MtAnssiAdIncompleteObject -InputObject $trusts `
            -Property 'TrustDirection', 'TrustType', 'TrustAttributes')
    $unreadNote = "$($unread.Count) of $($trusts.Count) trust relationships could not be " +
        'assessed: the domain controller did not return their direction, type or attributes.'
    $unfilteredTrusts = @($trusts | Where-Object { $_ -notin $unread } | Where-Object {
            ($_.TrustDirection -band $directionOutbound) -ne 0 -and
            ($_.TrustType -in $typeDownlevel, $typeUplevel) -and
            ($_.TrustAttributes -band $filteredOrOutOfScope) -eq 0
        })
    Write-Verbose "Trusts: $($trusts.Count), unfiltered outbound: $($unfilteredTrusts.Count)"

    if ($unfilteredTrusts.Count -eq 0) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        $summary = 'No unfiltered outbound domain trust relationship was found.'
        if ($trusts.Count -eq 0) {
            $summary = 'No trust relationship is configured in the domain.'
        }
        return Write-MtAnssiAdListPass -State $adState -Result $summary
    }

    $directionNames = @{ 2 = 'Outbound'; 3 = 'Bidirectional' }
    $typeNames = @{ 1 = 'Downlevel (Windows NT)'; 2 = 'Uplevel (Active Directory)' }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $unfilteredTrusts -Column ([ordered]@{
            'Trust partner' = { $_.TrustPartner }
            'Direction'     = { $directionNames[[int]$_.TrustDirection] }
            'Type'          = { $typeNames[[int]$_.TrustType] }
            'Attributes'    = { ConvertTo-MtAnssiAdTrustAttributeText -Value $_.TrustAttributes }
        })

    $result = "Found $($unfilteredTrusts.Count) outbound domain trust relationship(s) without " +
        'quarantine. An attacker having compromised a trusted domain can spoof users and ' +
        'computers of the local domain.'
    if ($unread.Count -gt 0) { $result += " $unreadNote" }
    $result += " $(Get-MtAnssiAdListObjectNote -State $adState)`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
