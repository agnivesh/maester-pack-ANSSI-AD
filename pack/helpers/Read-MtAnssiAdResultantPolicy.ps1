function Read-MtAnssiAdResultantPolicy {
    <#
    .SYNOPSIS
    Reads the resultant PSO of accounts, and whether the identity can read PSOs at all.

    .DESCRIPTION
    Reads msDS-ResultantPSO of the accounts by distinguished name. An account returned without it
    has no PSO, or a PSO the identity cannot see. By default only Domain Admins can read the PSOs
    (class msDS-PasswordSettings) and their container (class msDS-PasswordSettingsContainer),
    which have the same default permissions in the schema. PsoReadable is therefore true only when
    the pack's own search for both returns their values (Test-MtAnssiAdPsoReadable). The PSOs that
    Maester collected prove nothing here: Maester can read with a credential that the pack does
    not have. Returns Reason (the sentence to skip with when a read fails), Row and PsoReadable.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Account
    The privileged user accounts.

    .EXAMPLE
    Read-MtAnssiAdResultantPolicy -State $adState -Account $accounts

    Returns Reason, Row and PsoReadable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account
    )

    $result = [pscustomobject]@{ Reason = $null; Row = @(); PsoReadable = $false }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-ResultantPSO' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
        $filter = '(|(objectClass=msDS-PasswordSettingsContainer)' +
        '(objectClass=msDS-PasswordSettings))'
        $result.PsoReadable = Test-MtAnssiAdPsoReadable -Row @(
            Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -Filter $filter `
                -Attribute 'objectClass', 'whenCreated', 'msDS-MinimumPasswordLength')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The resultant password policies of the privileged accounts' `
            -SafeIdentity $context.SafeIdentity
        return $result
    }
    return $result
}
