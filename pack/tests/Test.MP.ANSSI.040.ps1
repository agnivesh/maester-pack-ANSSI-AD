function Test-MtAnssiAdDcEncryptionType {
    <#
    .SYNOPSIS
    ANSSI-AD-040: Domain controllers should only support AES for Kerberos.

    .DESCRIPTION
    Fails when a domain controller or read-only domain controller supports a weak Kerberos
    encryption algorithm in msDS-SupportedEncryptionTypes. The severity depends on what is found:
    High for DES (DES-CBC-CRC, DES-CBC-MD5, or USE_DES_KEY_ONLY in userAccountControl), Medium
    when neither AES128 nor AES256 is set (a controller without a value counts here), Low for
    RC4. The result carries the most severe level found.

    The domain controllers come from Maester. Maester does not collect
    msDS-SupportedEncryptionTypes, so the pack reads it, with userAccountControl, from the
    domain controller accounts itself, on the domain controller and with the TLS mode of
    Maester's connection, as the identity running Maester; the result names that identity.

    The test is skipped when the computers or domain controller entries were not read or are
    empty, when no domain controller account is found, when the read fails, or when it finds
    nothing but some controllers could not be assessed.

    Corresponds to the ANSSI Active Directory checkpoint vuln_dc_crypto.

    .EXAMPLE
    Test-MtAnssiAdDcEncryptionType

    Returns $true when every domain controller supports only AES, $false when one supports a
    weak algorithm, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.040.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.040',
        Title = 'Domain controllers should only support AES for Kerberos',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'authentication',
        ResourceType = 'DomainController',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'T1558.003',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcEncryptionType'

    $mostSevere = Get-MtAnssiAdSeverity -Grade 2, 3, 4
    $categories = @('Computers', 'DomainControllers')
    $adState = Get-MtADDomainState -Categories (@('Domain', 'Configuration') + $categories)
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name $categories
    $controllers = @()
    if (-not $reason) {
        $controllers = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
                -DomainController $adState.DomainControllers)
        if ($controllers.Count -eq 0) {
            $reason = 'No domain controller computer account was found in the collected data.'
        }
    }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $resolved = Resolve-MtAnssiAdEntraKerberosController -Controller $controllers -State $adState
    $controllers = @($resolved.Controller)
    $entraNote = Format-MtAnssiAdEntraKerberosNote -Resolution $resolved
    $context = Get-MtAnssiAdReadContext -State $adState
    $flag = '(userAccountControl:1.2.840.113556.1.4.803:={0})'
    $filter = '(&(objectCategory=computer)(|' + ($flag -f 8192) + ($flag -f 67108864) +
    '(primaryGroupID=516)(primaryGroupID=521)))'
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Filter $filter `
                -Attribute 'msDS-SupportedEncryptionTypes', 'userAccountControl')
    } catch {
        $failure = Format-MtAnssiAdReadFailure `
            -Subject 'The encryption types of the domain controllers' `
            -ErrorRecord $_ -SafeIdentity $context.SafeIdentity
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            (@($failure, $entraNote) | Where-Object { $_ }) -join ' ')
        return $null
    }

    $all = @(Get-MtAnssiAdDcCryptoFinding -Controller $controllers -Row $rows)
    $readNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The encryption types and account flags of the domain controllers'
    $note = (@($readNote, $entraNote) -ne '') -join ' '
    return Write-MtAnssiAdDcCryptoVerdict -Controller $all -ReadNote $note -Severity $mostSevere `
        -State $adState
}
