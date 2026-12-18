function Test-MtAnssiAdServerStalePassword90Day {
    <#
    .SYNOPSIS
    ANSSI-AD-046: Server passwords should be changed at least every 90 days.

    .DESCRIPTION
    Fails when the computer account of an enabled server has not changed its password for more
    than 90 days, or never did. Servers change their password automatically every 30 days by
    default. A server is a computer account whose operating system name contains Server and that
    is neither a domain controller nor a cluster account.

    A server whose enabled state is unknown cannot be assessed: the test fails when another
    server has a stale password and is skipped otherwise. The test is also skipped when a
    collection was not returned or no enabled server computer account is found.

    A computer without an operating system name that would be a finding if it were a server is
    named in the result and does not prevent a pass. The test is skipped for it only when no
    domain controller shows its operating system either.

    .EXAMPLE
    Test-MtAnssiAdServerStalePassword90Day

    Returns $true when every enabled server changed its password within 90 days, $false when one
    did not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.046.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.046',
        Title = 'Server passwords should be changed at least every 90 days',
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

    Write-Verbose 'Starting Test-MtAnssiAdServerStalePassword90Day'

    $maxAgeDays = 90
    $now = (Get-Date).ToUniversalTime()

    $adState = Get-MtADDomainState -Categories (
        'Computers', 'DomainControllers', 'ServiceAccounts', 'Configuration')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Computers', 'DomainControllers'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $computers = Get-MtAnssiAdServer -Computer $adState.Computers `
        -DomainController $adState.DomainControllers
    $servers = @($computers.Server)
    $cutoff = $now.AddDays(-$maxAgeDays)
    $found = Get-MtAnssiAdStaleComputer -Computer $servers `
        -Attribute PasswordLastSet -Cutoff $cutoff -NullIsStale
    $stale = @($found.Stale)
    $unread = @(Get-MtAnssiAdIncompleteObject -InputObject $servers -Property 'Enabled')
    $doubt = Get-MtAnssiAdServerDoubt -Server $computers -Cutoff $cutoff `
        -Attribute PasswordLastSet -EnabledCount $found.EnabledCount `
        -ServiceAccount $adState.ServiceAccounts -State $adState -Unread $unread `
        -UnreadText 'the directory did not return whether they are enabled'
    if ($stale.Count -eq 0 -and $doubt.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $doubt.Reason
        return $null
    }

    if ($stale.Count -eq 0) {
        return Write-MtAnssiAdListPass -State $adState -Table $doubt.Table -Result (
            "All $($found.EnabledCount) enabled servers changed their password within the " +
            "last $maxAgeDays days.$($doubt.Note)")
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($stale | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Server'            = { $_.Computer.Name }
            'Operating system'  = { $_.Computer.OperatingSystem }
            'Password last set' = { Format-MtAnssiAdDate $_.Date }
            'Last logon'        = { Format-MtAnssiAdDate $_.Computer.LastLogonDate -NullText 'Unknown' }
            'Age in days'       = {
                if ($null -eq $_.Date) { 'n/a' } else { [Math]::Floor(($now - $_.Date).TotalDays) }
            }
        })

    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $result = "$($stale.Count) of $($found.EnabledCount) enabled servers have not changed " +
        "their password for more than $maxAgeDays days, which indicates their secrets are not " +
        'renewed. The cause must be investigated: it may be a sign of compromise.'
    Add-MtTestResultDetail -Result (
        "$result$($doubt.Note) $listNote`n`n$table$($doubt.Table)")
    return $false
}
