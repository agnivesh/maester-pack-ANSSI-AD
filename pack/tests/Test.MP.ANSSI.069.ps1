function Test-MtAnssiAdRodcOrphanKrbtgt {
    <#
    .SYNOPSIS
    ANSSI-AD-069: Every RODC krbtgt account should be linked to a domain controller.

    .DESCRIPTION
    Fails when a user named krbtgt_ followed by a number exists that no read-only domain
    controller points to through msDS-KrbTgtLink. A link of any other account does not count.
    Each read-only domain controller (RODC) has its own krbtgt account for the tickets it
    issues; when an RODC is removed without a clean-up of its metadata, the account stays
    behind. Disabled accounts are reported too: these accounts are always disabled.

    The accounts come from Maester and from the pack's own search together. Maester does not
    collect msDS-KrbTgtLink, so that search reads the links too, on the domain controller and
    with the TLS mode of Maester's connection, as the identity running Maester; the result names
    that identity and the accounts that one of the two did not find.

    The test is skipped when the users were not read or are empty, when the search fails, or when
    it finds no orphan but some user names, or the flags of an account that holds a link, were not
    read, or List Object mode is on, in which an account can be hidden.

    Corresponds to the ANSSI Active Directory checkpoint vuln_rodc_orphan_krbtgt.

    .EXAMPLE
    Test-MtAnssiAdRodcOrphanKrbtgt

    Returns $true when every account named krbtgt_ followed by a number is linked, $false when
    one is not, and $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.069.md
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

    $adState = Get-MtADDomainState -Categories @('Users', 'Configuration')
    $reason = Get-MtAnssiAdEmptyDataReason -State $adState -Name 'Users'
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }

    $read = Read-MtAnssiAdRodcKrbtgt -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    $note = (@($read.SourceNote, $read.ReadNote, $listObject.Note) -ne '') -join ' '
    $unread = Format-MtAnssiAdKrbtgtGap -Account $read.Account -UnreadUser $read.Unread `
        -UserCount @($adState.Users).Count
    $gap = (@($unread, $listObject.Gap) -ne '') -join ' '
    return Write-MtAnssiAdKrbtgtVerdict -Account $read.Account -ReadNote $note -Gap $gap
}
