function Read-MtAnssiAdDirectoryTime {
    <#
    .SYNOPSIS
    Reads the current time of the domain controller that the pack's reads go to.

    .DESCRIPTION
    Asks the root DSE of the controller of Maester's connection (the same server, TLS mode and
    identity as Search-MtAnssiAdLdap) for currentTime, a generalized time in UTC. A comparison
    with the timestamps of the directory should use this time, not the clock of the machine that
    runs Maester, which may differ.

    After a transport failure it sends the request once more on a fresh connection
    (Send-MtAnssiAdLdapRequestWithRetry).

    Throws when the details of the connection are missing, the request fails, or the root DSE
    gives no entry or no currentTime that reads as a time, so the caller never compares with a
    guess.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdDirectoryTime -Evidence $adState.ProtocolEvidence

    Returns Time (a UTC datetime) and Server (the domain controller that answered).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
        -ArgumentList @('', '(objectClass=*)',
        [System.DirectoryServices.Protocols.SearchScope]::Base, [string[]]@('currentTime'))
    $response = Send-MtAnssiAdLdapRequestWithRetry -Endpoint $endpoint -Evidence $Evidence `
        -Request $request
    $entry = @($response.Entries)[0]
    if ($null -eq $entry) {
        throw "The domain controller $($endpoint.Server) returned no root DSE entry."
    }

    $attribute = $entry.Attributes['currentTime']
    $text = ''
    if ($null -ne $attribute) { $text = [string]@($attribute.GetValues([string]))[0] }
    $time = [datetime]::MinValue
    $isTime = $text -match '^\d{14}(\.\d+)?Z$' -and [datetime]::TryParseExact(
        $text.Substring(0, 14), 'yyyyMMddHHmmss', [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
        [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$time)
    if (-not $isTime) {
        throw "The root DSE of $($endpoint.Server) gave no usable currentTime ('$text')."
    }
    return [pscustomobject]@{ Time = $time; Server = $endpoint.Server }
}
