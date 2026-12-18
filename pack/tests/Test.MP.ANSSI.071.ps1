function Test-MtAnssiAdTrustTgtDelegation {
    <#
    .SYNOPSIS
    ANSSI-AD-071: Inbound trust relationships should not allow Kerberos delegation.

    .DESCRIPTION
    Reports inbound trust relationships outside of the forest that explicitly allow Kerberos TGT
    delegation.

    A trust relationship is reported when all of the following apply:
    - The trust is inbound or bidirectional: another domain or forest trusts the local domain.
    - The trust is not within the forest: WITHIN_FOREST (0x20) is not set.
    - CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800) is set: delegation is explicitly allowed.

    A trust relationship without a direction or attributes cannot be assessed: the test fails
    when another trust is reported, and is skipped otherwise.

    Corresponds to the ANSSI Active Directory checkpoint vuln_trusts_tgt_deleg.

    .EXAMPLE
    Test-MtAnssiAdTrustTgtDelegation

    Returns $true when no inbound trust allows delegation, else $false; $null when skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.071.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.071',
        Title = 'Inbound trust relationships should not allow Kerberos delegation',
        Product = 'ad',
        Feature = 'trusts',
        Area = 'access-control',
        ResourceType = 'Trust',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdTrustTgtDelegation'

    $directionInbound = 0x1; $withinForest = 0x20; $enableTgtDelegation = 0x800

    $adState = Get-MtADDomainState -Categories @('Trusts', 'Configuration')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Trusts'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $trusts = @($adState.Trusts)
    $assessable = @($trusts | Where-Object {
            $null -eq $_ -or $null -eq $_.TrustAttributes -or
            ($_.TrustAttributes -band $withinForest) -eq 0 })
    $unread = @(Get-MtAnssiAdIncompleteObject -InputObject $assessable `
            -Property 'TrustDirection', 'TrustAttributes')
    $unreadNote = "$($unread.Count) of $($trusts.Count) trust relationships could not be " +
        'assessed: the domain controller did not return their direction or attributes.'
    $delegatingTrusts = @($assessable | Where-Object {
            $_ -notin $unread -and
            ($_.TrustDirection -band $directionInbound) -ne 0 -and
            ($_.TrustAttributes -band $enableTgtDelegation) -ne 0 })
    Write-Verbose "Trusts: $($trusts.Count), allowing TGT delegation: $($delegatingTrusts.Count)"

    if ($delegatingTrusts.Count -eq 0) {
        if ($unread.Count -gt 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unreadNote
            return $null
        }
        $summary = 'No inbound trust relationship allowing Kerberos delegation was found.'
        if ($trusts.Count -eq 0) { $summary = 'No trust relationship is configured in the domain.' }
        return Write-MtAnssiAdListPass -State $adState -Result $summary
    }

    $directionNames = @{ 1 = 'Inbound'; 3 = 'Bidirectional' }
    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject @($delegatingTrusts |
            Sort-Object -Property TrustPartner) -Column ([ordered]@{
            'Trust partner' = { $_.TrustPartner }
            'Direction'     = {
                $directionNames[[int]$_.TrustDirection] ?? ('0x{0:X}' -f [int]$_.TrustDirection)
            }
            'Attributes'    = { ConvertTo-MtAnssiAdTrustAttributeText -Value $_.TrustAttributes }
        })

    $result = "Found $($delegatingTrusts.Count) inbound trust relationship(s) that allow " +
        'Kerberos delegation. A compromised resource of a trusting domain can authenticate ' +
        'as the accounts of the local domain that use it.'
    if ($unread.Count -gt 0) { $result += " $unreadNote" }
    Add-MtTestResultDetail -Result (
        "$result $(Get-MtAnssiAdListObjectNote -State $adState)`n`n$table")
    return $false
}
