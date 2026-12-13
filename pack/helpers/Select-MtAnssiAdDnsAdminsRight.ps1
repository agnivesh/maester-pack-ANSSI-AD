function Select-MtAnssiAdDnsAdminsRight {
    <#
    .SYNOPSIS
    Keeps the rights of DnsAdmins only when an account that is not privileged has them.

    .DESCRIPTION
    The DNS service gives DnsAdmins control of the MicrosoftDNS container, and ANSSI says that its
    members have the permission by default. The right is therefore reported when the group has a
    member that is not privileged, and it is certain when that member is. It is uncertain when
    every such member may be privileged after all, or when members may be hidden. Without such a
    member nobody uses the right, and the rows of the group are left out. Rows of other principals
    are returned as they are.

    .PARAMETER Row
    The rows of Get-MtAnssiAdUntrustedRight.

    .PARAMETER DnsAdmins
    The result of Get-MtAnssiAdDnsAdminsMember.

    .EXAMPLE
    Select-MtAnssiAdDnsAdminsRight -Row $rows -DnsAdmins $dnsAdmins

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $DnsAdmins
    )

    $isCertain = @($DnsAdmins.Member | Where-Object { -not $_.Uncertain }).Count -gt 0
    $isPossible = $DnsAdmins.Member.Count -gt 0 -or $DnsAdmins.Gap
    foreach ($item in $Row) {
        if (-not $DnsAdmins.Sid -or $item.Sid -ne $DnsAdmins.Sid) { $item; continue }
        if (-not $isPossible) { continue }
        $item | Add-Member -NotePropertyName Uncertain -NotePropertyValue (-not $isCertain) -Force
        $item | Add-Member -NotePropertyName Certain -NotePropertyValue $isCertain -Force
        $item | Add-Member -NotePropertyName Why -Force -NotePropertyValue (
            'The members of DnsAdmins may be privileged, or some of them may be hidden.')
        $item
    }
}
