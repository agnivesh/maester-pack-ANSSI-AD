function ConvertFrom-MtAnssiAdEntraKerberosKeyword {
    <#
    .SYNOPSIS
    Reads the SID of the Microsoft Entra Kerberos server computer account from the keywords of its
    service connection point.

    .DESCRIPTION
    Microsoft Entra Kerberos stores metadata about its server objects in the keywords attribute of
    the serviceConnectionPoint CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System.
    Microsoft does not document the format. The text is JSON with a ComputerAccountSid field (the
    format that PingCastle reads), so it is parsed as JSON and every other form is refused.

    Returns the SID, or $null when it cannot be told: no value, a value that is not a JSON object,
    no ComputerAccountSid, a value that is not a SID of the domain with a RID (a SID of another
    domain is refused), or several different SIDs in the values.

    .PARAMETER Keyword
    The values of the keywords attribute.

    .PARAMETER DomainSid
    The SID of the scanned domain, such as S-1-5-21-1-2-3.

    .EXAMPLE
    ConvertFrom-MtAnssiAdEntraKerberosKeyword -Keyword $values -DomainSid 'S-1-5-21-1-2-3'

    Returns S-1-5-21-1-2-3-1105 for a value holding that ComputerAccountSid.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Keyword,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $pattern = '^' + [regex]::Escape($DomainSid) + '-[1-9]\d{0,9}$'
    $found = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($text in $Keyword) {
        try {
            $parsed = ConvertFrom-Json -InputObject $text -NoEnumerate -ErrorAction Stop
        } catch {
            Write-Verbose 'A keywords value of the Entra Kerberos connection point is not JSON.'
            continue
        }
        if ($parsed -isnot [System.Management.Automation.PSCustomObject]) { continue }
        $sid = $parsed.PSObject.Properties['ComputerAccountSid']
        if ($null -eq $sid -or $sid.Value -isnot [string]) { continue }
        if ($sid.Value -cmatch $pattern) { $null = $found.Add($sid.Value) }
    }

    if ($found.Count -ne 1) { return $null }
    return @($found)[0]
}
