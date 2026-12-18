function Read-MtAnssiAdKeyCredentialHolder {
    <#
    .SYNOPSIS
    Reads the objects of the domain that hold a value in msDS-KeyCredentialLink.

    .DESCRIPTION
    Asks the domain controller, with the pack's own search, for every object of the domain
    partition with a value in msDS-KeyCredentialLink (an LDAP filter, so the domain is not read
    in full). Returns Row (sAMAccountName, objectGUID as bytes and the values as text) and Gap,
    the sentence for a read that was not possible: the root DSE did not name the domain
    partition, or the search failed. A search on an attribute returns no sign of the objects
    whose attribute the identity cannot read, so an empty Row is not proof of absence.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with RootDSE and ProtocolEvidence.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdKeyCredentialHolder -State $adState -SafeIdentity $context.SafeIdentity

    Returns Row and Gap.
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
        return [pscustomobject]@{ Row = @(); Gap = 'The domain partition was not returned by ' +
            'the root DSE, so the key credentials were not searched.' }
    }
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                -Filter '(msDS-KeyCredentialLink=*)' `
                -Attribute @('sAMAccountName', 'msDS-KeyCredentialLink') `
                -BinaryAttribute 'objectGUID')
    } catch {
        $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The key credentials'
        return [pscustomobject]@{ Row = @(); Gap = $failure }
    }
    Write-Verbose "Objects with a key credential: $($rows.Count)"
    return [pscustomobject]@{ Row = $rows; Gap = '' }
}
