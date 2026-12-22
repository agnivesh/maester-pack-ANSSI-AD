function Test-MtAnssiAdSsoAccount {
    <#
    .SYNOPSIS
    Additional check 107: The Entra Seamless SSO account (AZUREADSSOACC$) should be protected.

    .DESCRIPTION
    Finds the computer account that Microsoft Entra seamless single sign-on creates in a forest,
    AZUREADSSOACC$, by its name and by its service principal names, and fails when the Kerberos
    key of the account is old (the password was changed more than 30 days ago), when delegation
    is set on the account or resource-based delegation to it is allowed, or when it allows no
    AES type. Medium when the only problem is a password from 31 to 90 days old, else High.

    Its Kerberos key is shared with Entra ID: whoever holds it can forge tickets that sign in as any
    synchronized user.

    This check is not part of the ANSSI checklist.

    The test passes, and says so, when no such account exists and the search worked. It is
    skipped when the search or the time of the domain controller cannot be read, when List Object
    mode may hide the account, or when a value the verdict needs was not read and nothing was
    found.

    .EXAMPLE
    Test-MtAnssiAdSsoAccount

    Returns $true when the account is as Microsoft asks or does not exist, $false when it is
    not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.107.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.107',
        Title = 'The Entra Seamless SSO account (AZUREADSSOACC$) should be protected',
        Product = 'ad',
        Feature = 'hybrid-identity',
        Area = 'authentication',
        ResourceType = 'Computer',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdSsoAccount'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'RootDSE'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    $read = Read-MtAnssiAdSsoAccount -State $adState -SafeIdentity $context.SafeIdentity
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $readNote = "The pack read the domain as $($context.SafeIdentity)$($context.CredentialNote)."
    if ($read.Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Gap
        return $null
    }
    if (@($read.Account).Count -eq 0) {
        if ($listObject.Gap) {
            Add-MtTestResultDetail -SkippedBecause Custom `
                -SkippedCustomReason "$($listObject.Gap) $readNote"
            return $null
        }
        Add-MtTestResultDetail -Result ('The search found no account of Microsoft Entra ' +
            'seamless single sign-on (AZUREADSSOACC$ or a service name of the feature) in ' +
            "this domain. $readNote")
        return $true
    }

    try {
        $clock = Read-MtAnssiAdDirectoryTime -Evidence $adState.ProtocolEvidence
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $context.SafeIdentity `
                -Subject 'The time of the domain controller')
        return $null
    }
    $accounts = @(Get-MtAnssiAdSsoAccountFinding -Row $read.Account -Now $clock.Time)
    $verdict = Format-MtAnssiAdSsoVerdict -Account $accounts -Clock $clock `
        -ReadNote $readNote -Doubt $listObject.Gap
    if ($verdict.Skip) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $verdict.Text
        return $null
    }
    $severity = @{}
    if ($verdict.Severity) { $severity['Severity'] = $verdict.Severity }
    Add-MtTestResultDetail @severity -Result $verdict.Text
    return $verdict.Pass
}
