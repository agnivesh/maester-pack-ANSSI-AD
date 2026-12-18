function Read-MtAnssiAdLapsAttribute {
    <#
    .SYNOPSIS
    Reads the LAPS password attributes of the schema, with their search flags.

    .DESCRIPTION
    Asks the domain controller, with the pack's own search, for the attributeSchema objects of
    Windows LAPS and of the older Microsoft LAPS that hold a password: msLAPS-Password,
    msLAPS-EncryptedPassword, msLAPS-EncryptedPasswordHistory, msLAPS-EncryptedDSRMPassword,
    msLAPS-EncryptedDSRMPasswordHistory and ms-Mcs-AdmPwd. The schema partition comes from the
    root DSE of the state. Returns Row, one object per attribute found (Name, Kind, SearchFlags
    and SystemFlags, each flag a number or $null when it was not returned), and Gap, the sentence
    for a read that was not possible: the root DSE did not name the schema partition, or the
    search failed. An attribute that the schema lacks has no row.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with RootDSE and ProtocolEvidence.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Read-MtAnssiAdLapsAttribute -State $adState -SafeIdentity $context.SafeIdentity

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

    $kind = @{
        'msLAPS-Password'                     = 'clear text'
        'msLAPS-EncryptedPassword'            = 'encrypted'
        'msLAPS-EncryptedPasswordHistory'     = 'encrypted'
        'msLAPS-EncryptedDSRMPassword'        = 'encrypted'
        'msLAPS-EncryptedDSRMPasswordHistory' = 'encrypted'
        'ms-Mcs-AdmPwd'                       = 'clear text'
    }
    $base = [string]$State.RootDSE.SchemaNamingContext
    if (-not $base) {
        return [pscustomobject]@{ Row = @(); Gap = 'The schema partition was not returned by ' +
            'the root DSE, so the LAPS attributes were not read.' }
    }
    $names = ($kind.Keys | Sort-Object | ForEach-Object { "(lDAPDisplayName=$_)" }) -join ''
    $filter = "(&(objectClass=attributeSchema)(|$names))"
    try {
        $found = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                -Filter $filter -Attribute @('lDAPDisplayName', 'searchFlags', 'systemFlags'))
    } catch {
        $failure = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The LAPS attributes of the schema'
        return [pscustomobject]@{ Row = @(); Gap = $failure }
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $found) {
        $name = [string]@($item.Attribute['lDAPDisplayName'])[0]
        if (-not $kind.ContainsKey($name)) { continue }
        $flags = @{}
        foreach ($flag in 'searchFlags', 'systemFlags') {
            $number = 0
            $text = [string]@($item.Attribute[$flag])[0]
            $flags[$flag] = if ([int]::TryParse($text, [ref]$number)) { $number } else { $null }
        }
        $rows.Add([pscustomobject]@{
                Name        = $name
                Kind        = $kind[$name]
                SearchFlags = $flags['searchFlags']
                SystemFlags = $flags['systemFlags']
            })
    }
    Write-Verbose "LAPS attributes in the schema: $($rows.Count)"
    return [pscustomobject]@{ Row = $rows.ToArray(); Gap = '' }
}
