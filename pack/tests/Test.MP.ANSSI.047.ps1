function Test-MtAnssiAdClusterStalePassword {
    <#
    .SYNOPSIS
    ANSSI-AD-047: Cluster account passwords should be changed at least every 3 years.

    .DESCRIPTION
    Fails when the password of an enabled Windows server cluster computer account was last set more
    than 3 years ago, or never. A cluster account is a computer account with a service principal
    name that starts with MSClusterVirtualServer/: the cluster name account and the accounts of
    clustered services and applications carry it.

    A cluster account whose enabled state is unknown cannot be assessed: the test fails when
    another cluster account has a stale password and is skipped otherwise. The test is also
    skipped when the computer accounts were not returned or no enabled cluster account is found.

    .EXAMPLE
    Test-MtAnssiAdClusterStalePassword

    Returns $true when every enabled cluster account changed its password within 3 years, $false
    when one did not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.047.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.047',
        Title = 'Cluster account passwords should be changed at least every 3 years',
        Product = 'ad',
        Feature = 'computers',
        Area = 'identity-lifecycle',
        ResourceType = 'Computer',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdClusterStalePassword'

    $now = (Get-Date).ToUniversalTime()

    $adState = Get-MtADDomainState -Categories @('Computers', 'Configuration')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Computers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    # A cluster account is recognized by its service principal name alone, so the domain
    # controller entries are not needed.
    $clusters = (Get-MtAnssiAdServer -Computer $adState.Computers).Cluster
    $found = Get-MtAnssiAdStaleComputer -Computer @($clusters) `
        -Attribute PasswordLastSet -Cutoff $now.AddYears(-3) -NullIsStale
    $stale = @($found.Stale)
    Write-Verbose "Enabled: $($found.EnabledCount), stale password: $($stale.Count)"
    $unknownNote = "$($found.UnknownCount) cluster account(s) could not be assessed: the " +
        'directory did not return whether they are enabled.'

    if ($stale.Count -eq 0 -and $found.UnknownCount -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unknownNote
        return $null
    }

    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    if ($found.EnabledCount -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "No enabled cluster computer account was found in the collected data. $listNote")
        return $null
    }

    if ($stale.Count -eq 0) {
        return Write-MtAnssiAdListPass -State $adState -Result (
            "All $($found.EnabledCount) enabled cluster accounts changed their password within " +
            'the last 3 years.')
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Cluster account'   = { $_.Computer.Name }
            'Password last set' = { Format-MtAnssiAdDate $_.Date }
            'Last logon'        = { Format-MtAnssiAdDate $_.Computer.LastLogonDate -NullText 'Unknown' }
            'Age in days'       = {
                if ($null -eq $_.Date) { 'n/a' } else { [Math]::Floor(($now - $_.Date).TotalDays) }
            }
        })

    $result = "$($stale.Count) of $($found.EnabledCount) enabled cluster accounts have not " +
        'changed their password for more than 3 years, which indicates their secrets are not ' +
        'renewed.'
    if ($found.UnknownCount -gt 0) { $result += " $unknownNote" }

    Add-MtTestResultDetail -Result "$result $listNote`n`n$table"
    return $false
}
