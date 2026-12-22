function Test-MtAnssiAdDcSyncServicePrincipalName {
    <#
    .SYNOPSIS
    Additional check 115: Accounts with DCSync permissions should not have service principal names.

    .DESCRIPTION
    Fails when a user account (enabled or disabled) with effective DCSync permissions on the
    domain naming context root has a servicePrincipalName. Any domain user can request a
    Kerberos service ticket for that SPN and attempt offline password cracking (Kerberoasting),
    then use the compromised account to replicate domain secrets via DCSync.

    Computer accounts (including Domain Controllers and RODCs), managed service accounts, and
    group managed service accounts are excluded. Unlike ANSSI-AD-034, no PSO or AES-only
    exception is applied.

    The pack reads the DACL of the domain naming context root and group memberships itself, as
    the identity running Maester; the result names that identity. The test is skipped when the
    domain DACL or privileged index cannot be read, or when nothing is found but completeness
    gaps exist.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdDcSyncServicePrincipalName

    Returns $true when no user account with DCSync permissions has an SPN, $false when one
    does, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.115.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.115',
        Title = 'Accounts with DCSync permissions should not have service principal names',
        Product = 'ad',
        Feature = 'permissions',
        Area = 'privileged-access',
        ResourceType = 'Permission',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1003.006',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcSyncServicePrincipalName'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'ServiceAccounts', 'Configuration'
    )
    $read = Read-MtAnssiAdDomainObjectAce -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $trustees = @(Get-MtAnssiAdDcSyncTrustee -Ace $read.Ace)
    $assessment = Get-MtAnssiAdDcSyncSpnAccount -Trustee $trustees -Privileged $privileged `
        -State $adState
    $findings = @($assessment.Finding)
    $notes = "$($read.Note) $($privileged.ReadNote)".Trim()

    if ($findings.Count -eq 0) {
        if ($assessment.GapNote) {
            Add-MtTestResultDetail -SkippedBecause Custom `
                -SkippedCustomReason "$($assessment.GapNote) $notes".Trim()
            return $null
        }
        $passNotes = "$notes $($privileged.SearchNote)".Trim()
        Add-MtTestResultDetail -Result ('No user account with DCSync permissions has a ' +
            "service principal name. $passNotes")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $findings -Column ([ordered]@{
            'Account'                 = { $_.SamAccountName }
            'Enabled'                 = { $_.Enabled }
            'Service principal names' = { $_.ServicePrincipalName -join ', ' }
            'DCSync rights'           = { $_.Rights -join ', ' }
            'Granted through'         = { $_.Source -join ', ' }
            'Password last set'       = { Format-MtAnssiAdDate $_.PasswordLastSet }
            'Last logon'              = {
                Format-MtAnssiAdDate $_.LastLogonDate -NullText 'Unknown'
            }
        })
    $gapPrefix = if ($assessment.GapNote) { "$($assessment.GapNote) " } else { '' }
    Add-MtTestResultDetail -Result ("$($findings.Count) user account(s) with DCSync " +
        'permissions have a service principal name. Any domain user can request a Kerberos ' +
        'service ticket for them and attempt offline password cracking (Kerberoasting), then ' +
        'use the compromised account to replicate domain secrets via DCSync. ' +
        "$gapPrefix$notes`n`n$table")
    return $false
}
