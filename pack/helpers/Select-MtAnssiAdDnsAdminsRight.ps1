function Select-MtAnssiAdDnsAdminsRight {
    <#
    .SYNOPSIS
    Keeps the rights of DnsAdmins only when an account that is not privileged has them.

    .DESCRIPTION
    The DNS service gives DnsAdmins control of the MicrosoftDNS container, and ANSSI says that its
    members have the permission by default. The right is therefore reported when the group has a
    member that is not privileged, and it is certain when that member is. It is uncertain when
    every such member may be privileged after all, or when members may be hidden. Without such a
    member nobody uses the right, and the rows of the group are left out. While the SID of
    DnsAdmins is not known, a right of any SID of the domain that was not collected may be that of
    DnsAdmins: it is always uncertain, whoever the members are. Rows of other principals are
    returned as they are.

    .PARAMETER Row
    The rows of Get-MtAnssiAdUntrustedRight.

    .PARAMETER DnsAdmins
    The result of Get-MtAnssiAdDnsAdminsMember.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .EXAMPLE
    Select-MtAnssiAdDnsAdminsRight -Row $rows -DnsAdmins $dnsAdmins -Context $context

    Returns the rows to report.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $DnsAdmins,

        [Parameter(Mandatory)]
        [object] $Context
    )

    # While the SID is not known, a row may as well be that of an account the pack cannot judge.
    $isCertain = $DnsAdmins.Sid -and
    @($DnsAdmins.Member | Where-Object { -not $_.Uncertain }).Count -gt 0
    $isPossible = -not $DnsAdmins.Sid -or $DnsAdmins.Member.Count -gt 0 -or $DnsAdmins.Gap
    $why = 'The members of DnsAdmins may be privileged, or some of them may be hidden.'
    if (-not $DnsAdmins.Sid) {
        $why = 'It was not collected, and may be DnsAdmins, whose SID is not known: the ' +
        'group has rights here by default.'
    }
    foreach ($item in $Row) {
        if (-not (Test-MtAnssiAdDnsAdminsSid -Sid $item.Sid -DnsAdmins $DnsAdmins `
                    -Context $Context)) { $item; continue }
        if (-not $isPossible) { continue }
        $item | Add-Member -NotePropertyName Uncertain -NotePropertyValue (-not $isCertain) -Force
        $item | Add-Member -NotePropertyName Certain -NotePropertyValue $isCertain -Force
        $item | Add-Member -NotePropertyName Why -NotePropertyValue $why -Force
        $item
    }
}
