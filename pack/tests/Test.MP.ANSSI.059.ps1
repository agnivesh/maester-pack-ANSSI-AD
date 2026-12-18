function Test-MtAnssiAdServerInactive {
    <#
    .SYNOPSIS
    ANSSI-AD-059: Servers should authenticate at least every 90 days.

    .DESCRIPTION
    Fails when an enabled server has not authenticated for more than 90 days, according to the
    lastLogonTimestamp of its computer account. The attribute is replicated with a delay of up to
    14 days by default, which the limit absorbs. A server is a computer account whose operating
    system name contains Server and that is neither a domain controller nor a cluster account.

    A server without an enabled state or a lastLogonTimestamp cannot be assessed: the test is
    skipped unless another server is inactive, or when no enabled server is found.

    A computer without an operating system name that would be a finding if it were a server is
    named in the result and does not prevent a pass. The test is skipped for it only when no
    domain controller shows its operating system either.

    .EXAMPLE
    Test-MtAnssiAdServerInactive

    Returns $true when every enabled server authenticated within 90 days, $false when one did not,
    and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.059.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.059',
        Title = 'Servers should authenticate at least every 90 days',
        Product = 'ad',
        Feature = 'computers',
        Area = 'identity-lifecycle',
        ResourceType = 'Computer',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdServerInactive'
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
    $found = Select-MtAnssiAdInactiveServer -Server $servers -Cutoff $cutoff
    $inactive = @($found.Inactive); $unread = @($found.Unread)
    $unreadText = 'their userAccountControl or lastLogonTimestamp has no value'
    if ($found.LogonReadable) {
        $unreadText = 'the directory did not return whether they are enabled'
    }
    $doubt = Get-MtAnssiAdServerDoubt -Server $computers -Cutoff $cutoff `
        -Attribute LastLogonDate -EnabledCount $found.EnabledCount `
        -ServiceAccount $adState.ServiceAccounts -State $adState -Unread $unread `
        -UnreadText $unreadText
    if ($inactive.Count -eq 0 -and $doubt.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $doubt.Reason
        return $null
    }

    if ($inactive.Count -eq 0) {
        return Write-MtAnssiAdListPass -State $adState -Table $doubt.Table -Result (
            "All $($found.EnabledCount) enabled servers authenticated within the last " +
            "$maxAgeDays days.$($doubt.Note)")
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($inactive | Sort-Object -Property Date, { $_.Computer.Name }) `
        -DomainSource { $_.Computer.DistinguishedName } `
        -Column ([ordered]@{
            'Server'           = { $_.Computer.Name }
            'Operating system' = { $_.Computer.OperatingSystem }
            'Last logon'       = { Format-MtAnssiAdDate $_.Date }
            'Password last set' = { Format-MtAnssiAdDate $_.Computer.PasswordLastSet -NullText 'Never/Unknown' }
            'Age in days'      = { if ($_.Date) { [Math]::Floor(($now - $_.Date).TotalDays) } else { 'n/a' } }
        })

    $listNote = Get-MtAnssiAdListObjectNote -State $adState
    $result = "$($inactive.Count) of $($found.EnabledCount) enabled servers have not " +
        "authenticated for more than $maxAgeDays days. Servers must authenticate and change " +
        'their password at least every 30 days: a lack of authentication reveals an ' +
        'out-of-sync machine.'
    Add-MtTestResultDetail -Result (
        "$result$($doubt.Note) $listNote`n`n$table$($doubt.Table)")
    return $false
}
