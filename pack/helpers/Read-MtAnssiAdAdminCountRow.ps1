function Read-MtAnssiAdAdminCountRow {
    <#
    .SYNOPSIS
    Reads the accounts that have an adminCount, with the pack's own LDAP search.

    .DESCRIPTION
    The filter (&(objectClass=user)(adminCount=*)) is evaluated by the domain controller, so a
    large domain is not read in full; it matches users and computers. Returns Row, Reason and
    HasOne. Reason is a sentence to skip the test with when the search failed, and is empty
    otherwise. HasOne is true when at least one account has adminCount 1: Administrator and
    krbtgt always do, so without any the identity probably cannot read adminCount.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdAdminCountRow -Evidence $adState.ProtocolEvidence -SafeIdentity $safe

    Returns Row, Reason and HasOne.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string] $SafeIdentity
    )

    $result = [pscustomobject]@{ Row = @(); Reason = ''; HasOne = $false }
    try {
        $result.Row = @(Search-MtAnssiAdLdap -Evidence $Evidence `
                -Filter '(&(objectClass=user)(adminCount=*))' `
                -Attribute @('adminCount', 'userAccountControl', 'sAMAccountName', 'objectClass'))
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The adminCount values of the accounts'
        return $result
    }
    $result.HasOne = @($result.Row | Where-Object {
            @($_.Attribute['adminCount'])[0] -eq '1' }).Count -gt 0
    return $result
}
