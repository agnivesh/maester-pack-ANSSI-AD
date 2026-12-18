function Get-MtAnssiAdDomainNameText {
    <#
    .SYNOPSIS
    Lists the DNS names of domains for a result, escaped for markdown.

    .DESCRIPTION
    Returns the names in the order given, separated by commas. After 10 names the rest is
    counted: "and N more". Empty names are left out.

    .PARAMETER Domain
    The DNS names of the domains, for example Maester's Forest.Domains.

    .EXAMPLE
    Get-MtAnssiAdDomainNameText -Domain 'contoso.com', 'fabrikam.com'

    Returns 'contoso.com, fabrikam.com'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $Domain
    )

    $name = @($Domain | Where-Object { $_ })
    $text = Get-MtSafeMarkdown (($name | Select-Object -First 10) -join ', ')
    if ($name.Count -gt 10) { $text += ", and $($name.Count - 10) more" }
    return $text
}
