function Test-MtAnssiAdUserGuestEnabled {
    <#
    .SYNOPSIS
    ANSSI-AD-042: The Guest account should be disabled.

    .DESCRIPTION
    Reports the Guest account when it is enabled. The account is identified by its relative
    identifier 501, so a renamed Guest account is found too.

    The test is skipped when the user accounts were not returned, when no account with relative
    identifier 501 is in the collected data, and when no Guest account is enabled but the enabled
    state of one is unknown, because the state of the Guest account is then unknown.

    Corresponds to the ANSSI Active Directory checkpoint vuln_guest.

    .EXAMPLE
    Test-MtAnssiAdUserGuestEnabled

    Returns $true when the Guest account is disabled, $false when it is enabled, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.042.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.042',
        Title = 'The Guest account should be disabled',
        Product = 'ad',
        Feature = 'users',
        Area = 'access-control',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1078.001',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdUserGuestEnabled'

    $adState = Get-MtADDomainState -Categories @('Users')

    $missing = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Users'
    if ($missing) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $missing
        return $null
    }

    $guestAccounts = @($adState.Users | Where-Object { ([string]$_.Sid.Value) -match '-501$' })
    Write-Verbose "Accounts with relative identifier 501: $($guestAccounts.Count)"

    if ($guestAccounts.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            'The Guest account (relative identifier 501) was not found in the collected user ' +
            'data. The account that collected the data may not be allowed to read it.')
        return $null
    }

    $enabledGuests = @($guestAccounts | Where-Object { $_.Enabled -eq $true })
    $unknownCount = @($guestAccounts | Where-Object { $null -eq $_.Enabled }).Count
    $unknownNote = "$unknownCount Guest account(s) could not be assessed: the directory did not " +
        'return whether they are enabled.'

    if ($enabledGuests.Count -eq 0 -and $unknownCount -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $unknownNote
        return $null
    }

    if ($enabledGuests.Count -eq 0) {
        Add-MtTestResultDetail -Result 'The Guest account is disabled.'
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $enabledGuests -Column ([ordered]@{
            'Account'    = { $_.SamAccountName }
            'Last logon' = { Format-MtAnssiAdDate $_.LastLogonDate }
            'SID'        = { [string]$_.Sid.Value }
        })

    $result = "The Guest account is enabled. Unauthenticated network users can log on as Guest " +
        'with no password and reach every resource that is open to it.'
    if ($unknownCount -gt 0) { $result += " $unknownNote" }

    Add-MtTestResultDetail -Result "$result`n`n$table"
    return $false
}
