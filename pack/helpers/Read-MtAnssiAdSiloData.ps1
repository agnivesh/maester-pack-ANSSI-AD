function Read-MtAnssiAdSiloData {
    <#
    .SYNOPSIS
    Reads the authentication policy silos of the forest and the silo assigned to each account.

    .DESCRIPTION
    Finds the silos by class, (objectClass=msDS-AuthNPolicySilo), under CN=AuthN Silos,CN=AuthN
    Policy Configuration,CN=Services of the configuration partition, with name,
    msDS-AuthNPolicySiloEnforced and msDS-AuthNPolicySiloMembers, and reads
    msDS-AssignedAuthNPolicySilo of the accounts by distinguished name. Returns Reason (the
    sentence to skip with when the configuration naming context is unknown or a read fails),
    Silo (ConvertTo-MtAnssiAdSilo) and Row.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Account
    The privileged accounts.

    .EXAMPLE
    Read-MtAnssiAdSiloData -State $adState -Account $accounts

    Returns Reason, Silo and Row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account
    )

    $result = [pscustomobject]@{ Reason = $null; Silo = @(); Row = @() }
    $configuration = [string]$State.RootDSE.ConfigurationNamingContext
    if (-not $configuration) {
        $result.Reason = 'The configuration naming context was not returned by Maester, so the ' +
        'authentication policy silos cannot be read.'
        return $result
    }
    $context = Get-MtAnssiAdReadContext -State $State
    $base = "CN=AuthN Silos,CN=AuthN Policy Configuration,CN=Services,$configuration"
    try {
        $silos = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                -Filter '(objectClass=msDS-AuthNPolicySilo)' `
                -Attribute 'name', 'msDS-AuthNPolicySiloEnforced', 'msDS-AuthNPolicySiloMembers')
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-AssignedAuthNPolicySilo' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The authentication policy silos' -SafeIdentity $context.SafeIdentity
        return $result
    }
    $result.Silo = @(ConvertTo-MtAnssiAdSilo -Row $silos)
    return $result
}
