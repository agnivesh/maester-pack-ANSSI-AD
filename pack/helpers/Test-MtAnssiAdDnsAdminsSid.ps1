function Test-MtAnssiAdDnsAdminsSid {
    <#
    .SYNOPSIS
    Tells whether a SID is, or may be, that of DnsAdmins.

    .DESCRIPTION
    DnsAdmins has no fixed RID. When its SID is known, only that SID counts. Otherwise any SID of
    the domain that no collected object has may be the one; a SID of another domain, a
    well-known one or that of a collected object cannot.

    .PARAMETER Sid
    The SID to test.

    .PARAMETER DnsAdmins
    The result of Get-MtAnssiAdDnsAdminsMember.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Test-MtAnssiAdDnsAdminsSid -Sid $row.Sid -DnsAdmins $dnsAdmins -Context $context

    Returns $true for the default entry of DnsAdmins on the MicrosoftDNS container.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Sid,
        [Parameter(Mandatory)] [object] $DnsAdmins,
        [Parameter(Mandatory)] [object] $Context
    )

    if ($DnsAdmins.Sid) { return $Sid -eq $DnsAdmins.Sid }
    return $Sid -like "$($Context.DomainSid)-*" -and
    -not $Context.Privileged.Index.BySid.ContainsKey($Sid)
}
