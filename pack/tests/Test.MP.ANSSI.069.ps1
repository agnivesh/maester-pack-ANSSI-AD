function Test-MtAnssiAdRodcOrphanKrbtgt {
    <#
    .SYNOPSIS
    ANSSI-AD-069: Every RODC krbtgt account should be linked to a domain controller.

    .DESCRIPTION
    Fails when a user named krbtgt_ followed by a number exists that no computer account points
    to through msDS-KrbTgtLink. Each read-only domain controller (RODC) has its own krbtgt
    account for the tickets it issues; when an RODC is removed without a clean-up of its
    metadata, the account stays behind. Disabled accounts are reported too: these accounts are
    always disabled.

    The users come from Maester. Maester does not collect msDS-KrbTgtLink, so the pack reads the
    links itself, on the domain controller and with the TLS mode of Maester's connection, as the
    identity running Maester; the result names that identity.

    The test is skipped when the users were not read or are empty, when the links cannot be read
    while a user named krbtgt_ followed by a number exists, or when it finds no orphan but some
    user names were not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_orphan_krbtgt.

    .EXAMPLE
    Test-MtAnssiAdRodcOrphanKrbtgt

    Returns $true when every account named krbtgt_ followed by a number is linked, $false when
    one is not, and $null when the test is skipped.

    .LINK
    https://maester.dev/docs/commands/Test-MtAnssiAdRodcOrphanKrbtgt
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.069',
        Title = 'Every RODC krbtgt account should be linked to a domain controller',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'identity-lifecycle',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdRodcOrphanKrbtgt'

    $adState = Get-MtADDomainState -Categories @('Users')
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Users'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $users = @($adState.Users)
    $unread = @($users | Where-Object { [string]::IsNullOrEmpty([string]$_.SamAccountName) })
    $unreadText = "$($unread.Count) of $($users.Count) user accounts could not be assessed: " +
    'their account name was not read.'
    $accounts = @(Get-MtAnssiAdRodcKrbtgt -User $users)
    if ($accounts.Count -eq 0) {
        return Write-MtAnssiAdKrbtgtVerdict -Account @() -Unread $unread.Count `
            -UnreadText $unreadText -ReadNote ''
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                -Filter '(msDS-KrbTgtLink=*)' -Attribute 'msDS-KrbTgtLink')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The links of the krbtgt_ accounts' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }

    $links = @($rows | ForEach-Object { $_.Attribute['msDS-KrbTgtLink'] })
    $accounts = @(Get-MtAnssiAdRodcKrbtgt -User $users -LinkedDn $links)
    $note = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The msDS-KrbTgtLink values of the computers'
    return Write-MtAnssiAdKrbtgtVerdict -Account $accounts -Unread $unread.Count `
        -UnreadText $unreadText -ReadNote $note
}
