function Test-MtAnssiAdDomainPasswordAndLockoutPolicy {
    <#
    .SYNOPSIS
    Additional check 114: Default domain password policy lockout threshold and minimum length.

    .DESCRIPTION
    Fails when the default domain password policy on the domain root has lockoutThreshold disabled
    (0) or above 5, or minPwdLength below 15. Maester does not collect lockoutThreshold,
    lockoutDuration, or lockOutObservationWindow, so the pack reads all four attributes in one
    Base-scope LDAP search on the domain root as the identity running Maester; the result names
    that identity.

    The test is skipped when Domain or ProtocolEvidence is missing, the LDAP search fails, no
    domain root is returned, or lockoutThreshold or minPwdLength cannot be read or parsed.

    This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdDomainPasswordAndLockoutPolicy

    Returns $true when 1 <= lockoutThreshold <= 5 and minPwdLength >= 15, $false when either is
    violated, and $null when skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.114.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.114',
        Title = 'Default domain policy should enforce lockout threshold and password length',
        Product = 'ad',
        Feature = 'password-policy',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = 'T1110',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDomainPasswordAndLockoutPolicy'

    $adState = Get-MtADDomainState -Categories @('Domain')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain', 'ProtocolEvidence'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    $attrs = 'lockoutThreshold', 'minPwdLength', 'lockoutDuration', 'lockOutObservationWindow'
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Scope Base `
                -Filter '(objectClass=domainDNS)' -Attribute $attrs)
    } catch {
        $skip = (Format-MtAnssiAdReadFailure -Subject 'The domain password and lockout policy' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $skip
        return $null
    }

    $policy = Get-MtAnssiAdDomainLockoutPolicy -Row $rows -Context $context
    if ($policy.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $policy.Reason
        return $null
    }

    $domain = Get-MtSafeMarkdown ([string]$adState.Domain.DnsRoot)
    $note = Format-MtAnssiAdReadNote -Subject 'The domain password and lockout policy settings' `
        -Context $context
    $summary = "Observed on ${domain}: lockoutThreshold=$($policy.LockoutThreshold), " +
        "minPwdLength=$($policy.MinPwdLength), lockoutDuration=$($policy.LockoutDuration), " +
        "lockOutObservationWindow=$($policy.ObservationWindow)."
    $manualNote = ''
    if ($policy.LockoutThreshold -gt 0 -and $policy.LockoutDuration -eq 'Manual unlock') {
        $manualNote = ' Note: lockoutDuration is set to manual unlock, so locked accounts ' +
            'require administrator unlock, which increases denial-of-service risk.'
    }

    if ($policy.IsCompliant) {
        Add-MtTestResultDetail -Result (
            "The default domain password policy on $domain enforces an account lockout " +
            "threshold and minimum password length. $summary$manualNote $note")
        return $true
    }

    $issues = $policy.Weakness -join '; '
    Add-MtTestResultDetail -Result (
        "The default domain password policy on $domain does not meet the recommended " +
        "thresholds: $issues. $summary$manualNote $note")
    return $false
}
