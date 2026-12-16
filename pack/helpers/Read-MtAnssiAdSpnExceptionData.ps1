function Read-MtAnssiAdSpnExceptionData {
    <#
    .SYNOPSIS
    Reads the resultant PSO, encryption types, and PSOs for privileged users with SPNs.

    .DESCRIPTION
    Only queries LDAP when Candidate is non-empty. Reads msDS-ResultantPSO,
    msDS-SupportedEncryptionTypes, userAccountControl and pwdLastSet on the candidate accounts
    in one search, so the exception is judged on one consistent read rather than mixing the
    fresh encryption types with the userAccountControl and password date Maester cached
    earlier, and reads the PSOs and their container to verify PSO readability
    (Test-MtAnssiAdPsoReadable). Fails closed on any LDAP
    error or unreadable PSOs, returning a Note explaining why the exception could not be verified.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Candidate
    The privileged user accounts that have at least one service principal name.

    .EXAMPLE
    Read-MtAnssiAdSpnExceptionData -State $adState -Candidate $candidates

    Returns AccountRow, PsoRow, PsoReadable, and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Candidate
    )

    $result = [pscustomobject]@{
        AccountRow  = @()
        PsoRow      = @()
        PsoReadable = $false
        Note        = $null
    }
    if ($Candidate.Count -eq 0) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    $dns = @($Candidate | ForEach-Object { [string]$_.Item.DistinguishedName })
    $psoFilter = '(|(objectClass=msDS-PasswordSettingsContainer)' +
    '(objectClass=msDS-PasswordSettings))'
    $psoAttrs = @(
        'objectClass', 'whenCreated', 'whenChanged',
        'msDS-MinimumPasswordLength', 'msDS-MaximumPasswordAge'
    )
    try {
        $result.AccountRow = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-ResultantPSO', 'msDS-SupportedEncryptionTypes',
            'userAccountControl', 'pwdLastSet' `
                -DistinguishedName $dns)
        $result.PsoRow = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter $psoFilter -Attribute $psoAttrs)
        $result.PsoReadable = Test-MtAnssiAdPsoReadable -Row $result.PsoRow
        if (-not $result.PsoReadable) {
            $result.Note = 'The ANSSI PSO/AES exception could not be verified: the identity ' +
            "$($context.SafeIdentity) cannot read the fine-grained password policies (PSO)."
        } elseif ($result.PsoRow | Where-Object {
                @($_.Attribute['objectClass']) -contains 'msDS-PasswordSettings' -and (
                    -not @($_.Attribute['msDS-MaximumPasswordAge'])[0] -or
                    -not @($_.Attribute['whenChanged'])[0]
                )
            }) {
            $result.PsoReadable = $false
            $result.Note = 'The ANSSI PSO/AES exception could not be verified: required PSO ' +
            "attributes could not be read by $($context.SafeIdentity)."
        }
    } catch {
        $subject = 'The fine-grained password policies and encryption types for the SPN exception'
        $reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ -Subject $subject `
            -SafeIdentity $context.SafeIdentity
        $result.Note = "The ANSSI PSO/AES exception could not be verified: $reason"
    }
    return $result
}
