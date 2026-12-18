function Read-MtAnssiAdSsoAccount {
    <#
    .SYNOPSIS
    Finds the computer account of Microsoft Entra seamless single sign-on in the domain.

    .DESCRIPTION
    Asks the domain controller, with the pack's own search, for the objects whose sAMAccountName
    is AZUREADSSOACC$ or that hold one of the service principal names that Seamless SSO registers,
    given in full so that the directory can use its index: HTTP/, HOST/ and RestrictedKrbHost/
    with autologon.microsoftazuread-sso.com, and HTTP/ and HOST/ with aadg.windows.net.nsatc.net.
    Microsoft does not list the names; they come from published descriptions of the account. The
    SPN finds an account that was renamed. Returns Account, the rows found (sAMAccountName,
    pwdLastSet, userAccountControl, msDS-SupportedEncryptionTypes, msDS-AllowedToDelegateTo, and the
    msDS-AllowedToActOnBehalfOfOtherIdentity bytes), and Gap, the sentence for a read that was
    not possible: no domain partition in the root DSE, or a failed search.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with RootDSE and ProtocolEvidence.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdSsoAccount -State $adState -SafeIdentity $context.SafeIdentity

    Returns Account and Gap.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $base = [string]$State.RootDSE.DefaultNamingContext
    if (-not $base) {
        return [pscustomobject]@{ Account = @(); Gap = 'The domain partition was not returned ' +
            'by the root DSE, so the account of seamless single sign-on was not searched.' }
    }
    $names = 'HTTP/autologon.microsoftazuread-sso.com', 'HOST/autologon.microsoftazuread-sso.com',
    'RestrictedKrbHost/autologon.microsoftazuread-sso.com', 'HTTP/aadg.windows.net.nsatc.net',
    'HOST/aadg.windows.net.nsatc.net'
    $filter = '(|(sAMAccountName=AZUREADSSOACC$)' +
    (($names | ForEach-Object { "(servicePrincipalName=$_)" }) -join '') + ')'
    $attribute = @('sAMAccountName', 'pwdLastSet', 'userAccountControl',
        'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo')
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                -Filter $filter -Attribute $attribute `
                -BinaryAttribute 'msDS-AllowedToActOnBehalfOfOtherIdentity')
    } catch {
        $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The account of seamless single sign-on'
        return [pscustomobject]@{ Account = @(); Gap = $failure }
    }
    Write-Verbose "Seamless SSO accounts found: $($rows.Count)"
    return [pscustomobject]@{ Account = $rows; Gap = '' }
}
