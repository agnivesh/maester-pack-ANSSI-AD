function Read-MtAnssiAdResultantPolicy {
    <#
    .SYNOPSIS
    Reads the resultant PSO of accounts, and whether the identity can read PSOs at all.

    .DESCRIPTION
    Reads msDS-ResultantPSO of the accounts by distinguished name. An account returned without it
    has no PSO, or a PSO the identity cannot see. By default only Domain Admins can read the PSOs
    (class msDS-PasswordSettings) and their container (class msDS-PasswordSettingsContainer),
    which have the same default permissions in the schema. PsoReadable is therefore true when
    Maester read the values of a PSO, or when a search for the container returns its whenCreated:
    an object can be listed without its attributes being readable, so the object alone is no
    proof. Returns Reason (the sentence to skip with when a read fails), Row and PsoReadable.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the FineGrainedPasswordPolicies category.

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
    $read = @($State.FineGrainedPasswordPolicies | Where-Object { $null -ne $_.MinPwdLength })
    try {
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-ResultantPSO' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
        if ($read.Count -eq 0) {
            $read = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                    -Filter '(objectClass=msDS-PasswordSettingsContainer)' `
                    -Attribute 'whenCreated' |
                    Where-Object { @($_.Attribute['whenCreated'])[0] })
        }
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The resultant password policies of the privileged accounts' `
            -SafeIdentity $context.SafeIdentity
        return $result
    }
    $result.PsoReadable = $read.Count -gt 0
    return $result
}
