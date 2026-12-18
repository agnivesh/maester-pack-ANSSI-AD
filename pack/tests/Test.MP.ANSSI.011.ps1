function Test-MtAnssiAdUnconstrainedDelegation {
    <#
    .SYNOPSIS
    ANSSI-AD-011: Only domain controllers should be trusted for unconstrained delegation.

    .DESCRIPTION
    Fails when a user or computer account, enabled or disabled, that is not a writable domain
    controller has the TRUSTED_FOR_DELEGATION flag in userAccountControl. An account trusted for
    unconstrained delegation can act as any user that authenticates to it. By default, only
    writable domain controllers have it; a read-only domain controller does not. The result shows
    whether each account is enabled.

    The test is skipped when the users, computers or domain controller entries were not read or
    are empty. It is also skipped, with their number, when no account is found but some accounts
    have a delegation flag that was not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_delegation_t4d.

    .EXAMPLE
    Test-MtAnssiAdUnconstrainedDelegation

    Returns $true when no account other than a domain controller is trusted for unconstrained
    delegation, $false when one is, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.011.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.011',
        Title = 'Only domain controllers should be trusted for unconstrained delegation',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdUnconstrainedDelegation'

    $categories = @('Users', 'Computers', 'DomainControllers')
    $adState = Get-MtADDomainState -Categories ($categories + 'Configuration')

    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $candidates = @(Get-MtAnssiAdUnconstrainedAccount -User $adState.Users `
            -Computer $adState.Computers -DomainController $adState.DomainControllers)
    $accounts = @($candidates | Where-Object { $_.Assessed -eq $true })
    $unassessed = $candidates.Count - $accounts.Count
    $total = @($adState.Users).Count + @($adState.Computers).Count
    $unassessedText = "$unassessed of $total user and computer accounts could not be assessed: " +
    'their delegation flag was not read.'

    if ($accounts.Count -eq 0 -and $unassessed -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unassessedText
        return $null
    }
    if ($accounts.Count -eq 0) {
        return Write-MtAnssiAdListPass -State $adState -Result (
            'No account other than a domain controller is trusted for unconstrained delegation.')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($accounts | Sort-Object -Property Type, Name) `
        -Column ([ordered]@{
            'Type'             = { $_.Type }
            'Account'          = { $_.Name }
            'Enabled'          = { $_.Enabled ?? 'Unknown' }
            'Operating system' = { $_.OperatingSystem }
            'Last logon'       = { Format-MtAnssiAdDate $_.LastLogonDate }
        })

    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $note = if ($unassessed -gt 0) { " $unassessedText" } else { '' }
    $result = "$($accounts.Count) accounts that are not domain controllers are trusted " +
        'for unconstrained delegation. Such an account can act as any user that authenticates ' +
        "to it, which lets it elevate privileges and compromise the forest." +
        "$note $listNote`n`n$table"

    Add-MtTestResultDetail -Result $result
    return $false
}
