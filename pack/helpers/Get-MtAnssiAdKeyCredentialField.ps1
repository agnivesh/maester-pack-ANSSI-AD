function Get-MtAnssiAdKeyCredentialField {
    <#
    .SYNOPSIS
    Reads the fields that the pack uses from the entries of a key credential.

    .DESCRIPTION
    Returns Usage (KeyUsage), Source (KeySource), DeviceId (a GUID as text, empty for all zeros),
    Created (KeyCreationTime) and LastLogon (KeyApproximateLastLogonTimeStamp, UTC). A field
    that the blob does not hold is $null, and DeviceId is then empty.

    .PARAMETER Field
    The Field of Read-MtAnssiAdKeyCredentialEntry.

    .EXAMPLE
    Get-MtAnssiAdKeyCredentialField -Field $entry.Field
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Field
    )

    $result = [pscustomobject]@{
        Usage = $null; Source = $null; DeviceId = ''; Created = $null; LastLogon = $null
    }
    if ($Field.ContainsKey(4)) { $result.Usage = [int]$Field[4][0] }
    if ($Field.ContainsKey(5)) { $result.Source = [int]$Field[5][0] }
    if ($Field.ContainsKey(6) -and @($Field[6] | Where-Object { $_ -ne 0 }).Count -gt 0) {
        $result.DeviceId = ([guid]::new([byte[]]$Field[6])).ToString()
    }
    if ($Field.ContainsKey(8)) {
        $result.LastLogon = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($Field[8], 0))
    }
    if ($Field.ContainsKey(9)) {
        $result.Created = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($Field[9], 0))
    }
    return $result
}
