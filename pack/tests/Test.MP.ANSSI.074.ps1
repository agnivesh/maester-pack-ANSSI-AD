function Test-MtAnssiAdDomainSmartCardPasswordExpiration {
    <#
    .SYNOPSIS
    ANSSI-AD-074: Passwords of smart card only accounts should expire.

    .DESCRIPTION
    Fails when the attribute msDS-ExpirePasswordsOnSmartCardOnlyAccounts is not TRUE on the root
    of the domain. Without it, the password hash of an account that requires a smart card is set
    once and never rotates, so a stolen hash stays valid for as long as the account exists.

    Maester does not collect the attribute, so the pack reads it, with the domain functional
    level, from the domain root itself, on the domain controller and with the TLS mode of
    Maester's connection, as the identity running Maester; the result names that identity.

    The attribute only takes effect at the Windows Server 2016 domain functional level. The test
    is skipped below it; ANSSI-AD-017 reports the functional level. It is also skipped when the
    domain was not returned, the read fails or returns no domain root, or the functional level
    was not read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_smartcard_expire_passwords.

    .EXAMPLE
    Test-MtAnssiAdDomainSmartCardPasswordExpiration

    Returns $true when the attribute is TRUE, $false when it is FALSE or not set, and $null when
    the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.074.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.074',
        Title = 'Passwords of smart card only accounts should expire',
        Product = 'ad',
        Feature = 'password-policy',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1550.002',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDomainSmartCardPasswordExpiration'

    $name = 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts'
    $adState = Get-MtADDomainState -Categories @('Domain')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Scope Base `
                -Filter '(objectClass=domainDNS)' -Attribute 'msDS-Behavior-Version', $name)
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'The attributes of the domain root' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }

    $reason = Get-MtAnssiAdSmartCardRootReason -Row $rows -Context $context
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $domain = Get-MtSafeMarkdown ([string]$adState.Domain.DnsRoot)
    $note = Format-MtAnssiAdReadNote -Subject 'The attributes' -Context $context
    $value = @($rows[0].Attribute[$name] | Where-Object { $null -ne $_ })
    Write-Verbose "$name`: $($value -join ', ')"

    if ($value.Count -eq 1 -and $value[0] -eq 'TRUE') {
        Add-MtTestResultDetail -Result (
            "The attribute $name is TRUE on the root of the domain $domain. $note")
        return $true
    }

    $state = 'is not TRUE'
    if ($value.Count -eq 0) {
        $state = 'is not set'
    } elseif ($value[0] -eq 'FALSE') {
        $state = 'is FALSE'
    }
    Add-MtTestResultDetail -Result (
        "The attribute $name $state on the root of the domain $domain. The passwords of " +
        "accounts that require a smart card are not rotated automatically. $note")
    return $false
}
