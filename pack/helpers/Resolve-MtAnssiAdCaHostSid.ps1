function Resolve-MtAnssiAdCaHostSid {
    <#
    .SYNOPSIS
    Finds the SID of the one collected computer that has a DNS host name.

    .DESCRIPTION
    Returns Sid, AccountName (the sAMAccountName without its final $, which is the NetBIOS name
    of the computer) and Reason. Sid is $null, with a sentence in Reason, when there is no host
    name, when no collected computer with a SID has it (a server of another domain is not
    collected), or when several have it, since the name then does not tell which one is meant.
    Names are compared without regard to case.

    .PARAMETER HostName
    The DNS host name, as an enrollment service gives it.

    .PARAMETER Computer
    The collected computers, with DnsHostName, SamAccountName and Sid.

    .EXAMPLE
    Resolve-MtAnssiAdCaHostSid -HostName 'ca1.contoso.com' -Computer $adState.Computers

    Returns the SID of that computer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()]
        [string] $HostName,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $result = [PSCustomObject]@{ Sid = $null; AccountName = ''; Reason = $null }
    if (-not $HostName) {
        $result.Reason = 'The enrollment service names no host.'
        return $result
    }
    $found = @($Computer | Where-Object {
            [string]$_.DnsHostName -eq $HostName -and (ConvertFrom-MtAnssiAdSidValue -Value $_.Sid)
        })
    if ($found.Count -eq 0) {
        $result.Reason = 'The host is not among the computers of the domain.'
    } elseif ($found.Count -gt 1) {
        $result.Reason = 'The name of the host is that of several computers.'
    } elseif ([string]$found[0].SamAccountName -notmatch '^([^$]+)\$$') {
        $result.Reason = 'The account name of the host was not read or is not that of a computer.'
    } else {
        $result.Sid = ConvertFrom-MtAnssiAdSidValue -Value $found[0].Sid
        $result.AccountName = $Matches[1]
    }
    return $result
}
