function Test-MtAnssiAdDomainMachineAccountQuota {
    <#
    .SYNOPSIS
    ANSSI-AD-075: Authenticated users should not be able to join computers to the domain.

    .DESCRIPTION
    Fails when the ms-DS-MachineAccountQuota attribute of the domain root is greater than 0. By
    default any authenticated user may join up to 10 computers to the domain. A value of 0 or
    less lets no one join computers through the quota.

    The test is skipped when the domain object or an integer value of the attribute is not in
    the collected data.

    Corresponds to the ANSSI Active Directory checkpoint vuln_user_accounts_machineaccountquota.

    .EXAMPLE
    Test-MtAnssiAdDomainMachineAccountQuota

    Returns $true when the quota is 0 or less, $false when it is greater, and $null when the
    test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.075.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.075',
        Title = 'Authenticated users should not be able to join computers to the domain',
        Product = 'ad',
        Feature = 'domain-and-forest',
        Area = 'access-control',
        ResourceType = 'Tenant',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDomainMachineAccountQuota'

    $adState = Get-MtADDomainState -Categories @('Domain')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    # An empty value cannot be told apart from an attribute that could not be read.
    $quota = 0
    if (-not [int]::TryParse([string]$adState.Domain.MsDsMachineAccountQuota, [ref]$quota)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The ms-DS-MachineAccountQuota attribute of the domain has no integer value in the ' +
            'collected data.')
        return $null
    }
    Write-Verbose "ms-DS-MachineAccountQuota: $quota"

    if ($quota -le 0) {
        $summary = "ms-DS-MachineAccountQuota is $($quota): authenticated users cannot join " +
            'computers to the domain.'
        Add-MtTestResultDetail -Result $summary
        return $true
    }

    $result = "ms-DS-MachineAccountQuota is $($quota): any authenticated user can join up " +
        "to $quota computers to the domain. The computer accounts created this way are owned " +
        "by the account that created them, which gives it full control over them."

    Add-MtTestResultDetail -Result $result
    return $false
}
