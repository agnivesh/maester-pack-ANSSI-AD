function Test-MtAnssiAdServiceAccountEncryptionType {
    <#
    .SYNOPSIS
    ANSSI-AD-057: Service accounts should declare support for Kerberos AES encryption.

    .DESCRIPTION
    Fails when a user account with a servicePrincipalName does not declare AES128 or AES256 in
    msDS-SupportedEncryptionTypes, because the attribute is not set or has neither AES bit. The
    domain controllers use the attribute to choose the encryption of the tickets issued to the
    service; ANSSI asks for an explicit value, for example 28 (0x1C). Disabled accounts are
    reported too.

    Computer accounts, including managed and group managed service accounts, are not evaluated,
    and neither are the krbtgt accounts of the key distribution center: krbtgt, and krbtgt_
    followed by a number when msDS-SecondaryKrbTgtNumber has a value.

    Maester does not collect msDS-SupportedEncryptionTypes, so the pack reads these accounts
    itself, on the domain controller and with the TLS mode of Maester's connection, as the
    identity running Maester; the result names that identity.

    The test is skipped when the domain was not returned, when the read fails or returns no
    account (the krbtgt account always has a service principal name), or when it finds nothing
    but some values are not a number, an account that does not declare AES hides its class, or
    List Object mode is on.

    Corresponds to the ANSSI Active Directory checkpoint vuln_kerberos_properties_encryption.

    .EXAMPLE
    Test-MtAnssiAdServiceAccountEncryptionType

    Returns $true when every service account declares AES, $false when one does not, and $null
    when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.057.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.057',
        Title = 'Service accounts should declare support for Kerberos AES encryption',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdServiceAccountEncryptionType'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $reason = Get-MtAnssiAdMissingDataReason -State $adState -Name 'Domain'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence `
                -Filter '(servicePrincipalName=*)' `
                -Attribute 'objectClass', 'sAMAccountName', 'servicePrincipalName',
                'msDS-SupportedEncryptionTypes', 'userAccountControl',
                'msDS-SecondaryKrbTgtNumber')
    } catch {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            Format-MtAnssiAdReadFailure -Subject 'User accounts with a service principal name' `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity)
        return $null
    }
    $picked = Split-MtAnssiAdClassRow -Row $rows -Class 'user'
    $users = @($picked.Row | Where-Object { $_.Attribute['objectClass'] -notcontains 'computer' })
    $hidden = @(Get-MtAnssiAdServiceAccountAesSupport -Row $picked.Hidden |
            Where-Object { $_.SupportsAes -ne $true })
    $hiddenGap = Format-MtAnssiAdHiddenClassGap -Count $hidden.Count `
        -Kind 'user accounts without AES'
    if ($users.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "${hiddenGap}User accounts with a service principal name were not assessed: the " +
            "pack, reading as $($context.SafeIdentity), received none whose class is user. The " +
            'krbtgt account always has one: the identity may lack read access.')
        return $null
    }

    $accounts = @(Get-MtAnssiAdServiceAccountAesSupport -Row $users)
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = 'An account whose service principal names the identity cannot read is not found. ' +
    "$(Get-MtAnssiAdListContentsLimit) " + (Format-MtAnssiAdReadNote -Context $context `
            -Subject 'The user accounts with a service principal name') + " $($listObject.Note)"
    return Write-MtAnssiAdServiceAesVerdict -Account $accounts -ReadNote $note.Trim() `
        -Gap "$hiddenGap$($listObject.Gap)"
}
