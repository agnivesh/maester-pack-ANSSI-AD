function Get-MtAnssiAdPrivilegedCountText {
    <#
    .SYNOPSIS
    Writes the summary and the group table of the check of the number of privileged accounts.

    .DESCRIPTION
    Returns Summary, the count with its limit and the domains behind the limit, and LeadTable,
    a markdown table of the accounts by privileged group (empty when no account has a group).

    .PARAMETER Counted
    The counted privileged accounts, each with its Group.

    .PARAMETER Limit
    The limit of accounts.

    .PARAMETER DomainCount
    The number of domains of the forest.

    .PARAMETER DomainName
    The DNS names of the domains of the forest.

    .PARAMETER RootNote
    Whether the count leaves out the Enterprise Admins of the forest root domain.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedCountText -Counted $counted -Limit 50 -DomainCount 1 `
        -DomainName 'contoso.com' -RootNote $false

    Returns Summary and LeadTable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Counted,

        [Parameter(Mandatory)]
        [int] $Limit,

        [Parameter(Mandatory)]
        [int] $DomainCount,

        [Parameter(Mandatory)]
        [string[]] $DomainName,

        [Parameter(Mandatory)]
        [bool] $RootNote
    )

    $names = Get-MtAnssiAdDomainNameText -Domain $DomainName
    $summary = "The domain has $($Counted.Count) privileged accounts. The limit is $Limit (50, " +
    "or 3 per domain of the $DomainCount-domain forest ($names) when that is higher)."
    if ($RootNote) {
        $summary += ' The count leaves out the Enterprise Admins of the forest root domain.'
    }
    $order = @{ Expression = 'Count'; Descending = $true }, 'Name'
    $byGroup = @($Counted | ForEach-Object { $_.Group } | Where-Object { $_ } |
            Group-Object | Sort-Object -Property $order)
    $table = ''
    if ($byGroup.Count -gt 0) {
        $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $byGroup -Column ([ordered]@{
                'Privileged group' = { $_.Name }
                'Accounts'         = { $_.Count }
            })
    }
    return [pscustomobject]@{ Summary = $summary; LeadTable = $table }
}
