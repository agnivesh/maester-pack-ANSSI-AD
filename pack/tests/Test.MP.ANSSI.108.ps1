function Test-MtAnssiAdKeyCredentialLink {
    <#
    .SYNOPSIS
    Additional check 108: Key credentials on privileged accounts should come from a known device.

    .DESCRIPTION
    Reads the objects with a value in msDS-KeyCredentialLink and judges those that are privileged
    accounts or domain controllers. The attribute lets whoever holds the private key of a value
    sign in as the account with Kerberos public-key authentication (shadow credentials). Windows
    Hello for Business, security keys and the device keys that computers register for themselves
    write it legitimately, so most values are only listed. The test fails only for a key of a
    privileged user that was made in AD on no computer, in a forest whose only domain this is.
    The result table shows the usage, source, device and creation time of each value.

    This check is not part of the ANSSI checklist.

    The test is skipped when the privileged accounts cannot be listed, when the search fails,
    when a value does not follow the specification, when the list of privileged accounts may be
    incomplete, when a device lookup fails, when List Object mode may hide an object, or when the
    identity may not be able to read the attribute and no finding exists. A finding still fails.

    .EXAMPLE
    Test-MtAnssiAdKeyCredentialLink

    Returns $true when no key credential of a privileged account or domain controller is a
    finding, $false when one is, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.108.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.108',
        Title = 'Key credentials on privileged accounts should come from a known device',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1556',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdKeyCredentialLink'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Users', 'Computers', 'Groups',
        'Configuration', 'DomainControllers')
    $privileged = Get-MtAnssiAdPrivilegedAccount -State $adState
    if ($privileged.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $privileged.Reason
        return $null
    }

    $context = Get-MtAnssiAdReadContext -State $adState
    $read = Read-MtAnssiAdKeyCredentialHolder -State $adState -SafeIdentity $context.SafeIdentity
    if ($read.Gap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Gap
        return $null
    }

    $controller = @(Get-MtAnssiAdDomainController -Computer $adState.Computers `
            -DomainController $adState.DomainControllers)
    $selected = Select-MtAnssiAdKeyCredentialHolder -Row $read.Row -Privileged $privileged `
        -DomainController $controller
    $device = Resolve-MtAnssiAdKeyDevice -State $adState -Holder $selected.Holder `
        -SafeIdentity $context.SafeIdentity
    $judgement = Get-MtAnssiAdKeyCredentialJudgement -Holder $selected.Holder `
        -Resolved $device.Resolved -DeviceGap $device.Gap -SingleDomain:$device.SingleDomain
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $proven = @($selected.Holder).Count -gt 0 -or
        (Test-MtAnssiAdIdentityPrivileged -Identity $context.Identity -Privileged $privileged)
    $readDoubt = if (-not $proven) {
        'Whether this identity may read msDS-KeyCredentialLink is not known: Microsoft ' +
        'documents who may write the attribute, not who may read it, and a search returns ' +
        'nothing for an object whose attribute the reader cannot read, so an empty result ' +
        'proves nothing. Run the pack as a Domain Admin.'
    }
    $doubt = @($device.Gap, $listObject.Gap, $readDoubt) | Where-Object { $_ }
    Write-Verbose "Holders judged: $(@($selected.Holder).Count), outside: $($selected.OutsideCount)"

    return Write-MtAnssiAdKeyCredentialVerdict -Judgement $judgement -Privileged $privileged `
        -Doubt $doubt -OutsideCount $selected.OutsideCount -ReadNote (
        "The pack read the domain as $($context.SafeIdentity)$($context.CredentialNote).")
}
