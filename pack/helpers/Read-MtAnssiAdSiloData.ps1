function Read-MtAnssiAdSiloData {
    <#
    .SYNOPSIS
    Reads the authentication policy silos of the forest and the silo assigned to each account.

    .DESCRIPTION
    Reads every object below CN=AuthN Policy Configuration,CN=Services of the configuration
    partition, with name, msDS-AuthNPolicySiloEnforced and msDS-AuthNPolicySiloMembers, and picks
    the silos by class after the search (Read-MtAnssiAdObject). A silo can only be below CN=AuthN
    Silos there: an object that hides its class in that place, or the container itself, may be a
    silo with any member. It is added without values, so that an account assigned to it is not
    assessed. Then reads msDS-AssignedAuthNPolicySilo of the accounts by distinguished name.

    Returns Reason (the sentence to skip with when the configuration naming context is unknown or
    a read fails), Silo (ConvertTo-MtAnssiAdSilo), HiddenCount, the number of these hidden
    objects, and Row.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Account
    The privileged accounts.

    .EXAMPLE
    Read-MtAnssiAdSiloData -State $adState -Account $accounts

    Returns Reason, Silo, HiddenCount and Row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account
    )

    $result = [pscustomobject]@{ Reason = $null; Silo = @(); Row = @(); HiddenCount = 0 }
    $configuration = [string]$State.RootDSE.ConfigurationNamingContext
    if (-not $configuration) {
        $result.Reason = 'The configuration naming context was not returned by Maester, so the ' +
        'authentication policy silos cannot be read.'
        return $result
    }
    $base = "CN=AuthN Policy Configuration,CN=Services,$configuration"
    $read = Read-MtAnssiAdObject -State $State -Subject 'authentication policy silos' `
        -SearchBase $base `
        -Class 'msDS-AuthNPolicySilo' -Attribute 'name', 'objectClass',
    'msDS-AuthNPolicySiloEnforced', 'msDS-AuthNPolicySiloMembers'
    $result.Reason = $read.Reason
    if ($result.Reason) { return $result }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-AssignedAuthNPolicySilo' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The silos assigned to the accounts' -SafeIdentity $context.SafeIdentity
        return $result
    }
    $hidden = @($read.Hidden | Where-Object {
            ",$($_.DistinguishedName)".EndsWith(",CN=AuthN Silos,$base", 'OrdinalIgnoreCase') } |
            ForEach-Object {
            [pscustomobject]@{ DistinguishedName = $_.DistinguishedName; Attribute = @{} } })
    $result.HiddenCount = $hidden.Count
    $result.Silo = @(ConvertTo-MtAnssiAdSilo -Row (@($read.Row) + $hidden))
    return $result
}
