function Test-MtAnssiAdDelegationToUnregisteredService {
    <#
    .SYNOPSIS
    Additional check 102: Constrained delegation should not target unregistered SPNs
    (SPN-jacking).

    .DESCRIPTION
    Fails when an account has constrained delegation (msDS-AllowedToDelegateTo) to a service
    principal name that no account of the domain holds, directly or through the HOST alias of
    sPNMappings. Whoever can write servicePrincipalName on any account can register that name and
    then receives the tickets that the delegation allows (SPN-jacking, Elad Shamir, 2022).

    This is settled only when the scanned domain is the only domain of its forest, since a service
    principal name may belong to an account of another domain, and only for hosts that are a single
    label or in the DNS name of the domain, since another host may belong to another forest. Other
    targets that nobody holds here are counted as not assessed, and the test is skipped when it
    finds nothing else. It is also skipped when List Object mode is on, since an account that
    holds the name could be hidden from the search.

    The pack reads the accounts and the names itself, as the identity running Maester; the result
    names that identity. This check is not part of the ANSSI checklist.

    .EXAMPLE
    Test-MtAnssiAdDelegationToUnregisteredService

    Returns $true when every target is held, $false when one is not, and $null when the test is
    skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.102.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.102',
        Title = 'Constrained delegation should not target unregistered SPNs (SPN-jacking)',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDelegationToUnregisteredService'

    $adState = Get-MtADDomainState -Categories @('Domain', 'Configuration')
    $read = Get-MtAnssiAdGhostDelegation -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $adState
    Write-Verbose "Accounts: $($read.Total), single domain: $($read.SingleDomain)"
    return Write-MtAnssiAdGhostDelegationVerdict -Read $read -ListObject $listObject
}
