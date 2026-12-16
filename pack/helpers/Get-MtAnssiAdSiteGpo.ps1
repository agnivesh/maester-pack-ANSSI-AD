function Get-MtAnssiAdSiteGpo {
    <#
    .SYNOPSIS
    Lists the GPOs linked to sites.

    .DESCRIPTION
    Reads the gPLink attribute of each site and returns Gpo, the distinguished names of the GPOs
    with an enabled link, ByGpo (each such GPO's distinguished name to the sites that link it),
    and UnreadLink, the sites that were not found or whose gPLink was not
    read to its end. Blocking inheritance in an organizational unit stops the links of a site
    that are not enforced; that is not taken into account, so the list can hold a GPO that does
    not apply. Throws when a search fails.

    .PARAMETER SiteDn
    The distinguished names of the sites.

    .PARAMETER ProtocolEvidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdSiteGpo -SiteDn $site -ProtocolEvidence $evidence

    Returns the GPOs in Gpo.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $SiteDn,

        [Parameter(Mandatory)]
        [object] $ProtocolEvidence
    )

    $gpo = [System.Collections.Generic.List[string]]::new()
    $byGpo = @{}
    $unread = [System.Collections.Generic.List[string]]::new()
    $sites = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $SiteDn -Attribute 'gPLink' `
            -ProtocolEvidence $ProtocolEvidence)
    foreach ($site in $sites) {
        if ($null -eq $site.Attribute) { $unread.Add($site.DistinguishedName); continue }
        $value = [string]@($site.Attribute['gPLink'])[0]
        $link = ConvertFrom-MtAnssiAdGpLink -Value $value
        if ($link.Unparsed) { $unread.Add($site.DistinguishedName) }
        foreach ($item in $link.Link) {
            if ($item.Disabled) { continue }
            $gpo.Add($item.Gpo)
            [string[]]$existing = if ($byGpo.ContainsKey($item.Gpo)) { @($byGpo[$item.Gpo]) } else { @() }
            $byGpo[$item.Gpo] = @($existing + @($site.DistinguishedName) | Select-Object -Unique)
        }
    }
    return [pscustomobject]@{ Gpo = $gpo.ToArray(); ByGpo = $byGpo; UnreadLink = $unread.ToArray() }
}
