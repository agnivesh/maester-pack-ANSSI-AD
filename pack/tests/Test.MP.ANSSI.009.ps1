function Test-MtAnssiAdDcResourceDelegation {
    <#
    .SYNOPSIS
    ANSSI-AD-009: No privileged account should allow resource-based constrained delegation.

    .DESCRIPTION
    Fails when a domain controller, a krbtgt account or another privileged account has a
    msDS-AllowedToActOnBehalfOfOtherIdentity security descriptor with at least one effective Allow
    ACE: the accounts it allows can obtain tickets to it on behalf of any user. Empty or deny-only
    DACLs are ignored. Allowed principals are resolved against Users, Computers, Groups and
    well-known SIDs, falling back to the raw SID when unresolved. Unparseable or missing
    descriptors are treated as unassessed, as is an Allow entry an earlier Deny entry for a
    group may cancel, since the group membership of the allowed account is not assessed.

    A privileged account is a member, direct, nested or through its primary group, of a
    privileged group of ANSSI (Get-MtAnssiAdPrivilegedAccount).

    Maester does not collect the attribute, so the pack reads it, as the identity running
    Maester, named in the result. The test is skipped when the computers or domain controller
    entries are missing or empty, no domain controller is found, or the read fails; and when it
    finds nothing but another object has the attribute and the list of privileged accounts is
    missing or may be incomplete, or the account name of an object with the attribute was not
    read.

    Corresponds to the ANSSI Active Directory checkpoint vuln_delegation_sourcedeleg.

    .EXAMPLE
    Test-MtAnssiAdDcResourceDelegation

    Returns $true when none allows it, $false when one does, $null when the test is skipped.

    .LINK
    https://github.com/agnivesh/maester-pack-ANSSI-AD/blob/main/pack/tests/Test.MP.ANSSI.009.md
    #>
    [MaesterTest(
        Id = 'MP.ANSSI.009',
        Title = 'No privileged account should allow resource-based constrained delegation',
        Product = 'ad',
        Feature = 'domain-controllers',
        Area = 'privileged-access',
        ResourceType = 'DomainController',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558',
        Service = 'ActiveDirectory',
        Author = 'agnivesh'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Write-Verbose 'Starting Test-MtAnssiAdDcResourceDelegation'

    $adState = Get-MtADDomainState -Categories @(
        'Domain', 'Users', 'Computers', 'Groups', 'Configuration',
        'DomainControllers')
    $read = Read-MtAnssiAdResourceDelegation -State $adState
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }

    return Write-MtAnssiAdResourceDelegationVerdict -Read $read
}
