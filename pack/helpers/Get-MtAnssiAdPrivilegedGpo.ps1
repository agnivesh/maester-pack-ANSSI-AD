function Get-MtAnssiAdPrivilegedGpo {
    <#
    .SYNOPSIS
    Reads the group policy objects that apply to privileged accounts through their containers.

    .DESCRIPTION
    Reads the gPLink and gPOptions attributes of the domain root and of every container above the
    given accounts (with their owner and DACL, read by Get-MtAnssiAdObjectSecurity), works out the
    GPOs that apply with Get-MtAnssiAdAppliedGpo, adds those linked to the given sites
    (Get-MtAnssiAdSiteGpo), and reads the owner, DACL and display name of each GPO of the domain.
    A gPLink that the identity cannot read is omitted by the directory like an empty one (MS-ADTS
    3.1.1.4.3), so the GPOs found can be fewer than those that apply. Most containers have no
    link, so a missing one says nothing; but the domain root and OU=Domain Controllers hold one by
    default, and NoLink names these when the same read returned none. Returns an object with Gpo
    (the GPOs read, each with DisplayName, empty when it was not read, and LinkedAt, the
    distinguished names of the containers and sites read that link it with an enabled link),
    OutsideGpoCount (the
    number of GPOs of another domain, which are not read), OutsideAccount (the accounts of other
    domains) UnreadLink (the containers whose gPLink was not read to its end) and MissingContainer
    (the containers that were not found), for the caller to count as not assessed. A link can
    outlive its GPO: one that was not found is returned with its Problem and Ace $null, for the
    caller to count as not assessed. Throws when a read fails.

    .PARAMETER Account
    The distinguished names of the privileged accounts.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER ProtocolEvidence
    The protocol evidence of the collected state, used to open the LDAP connection.

    .PARAMETER SiteDn
    The sites whose linked GPOs apply to some of the accounts.

    .EXAMPLE
    Get-MtAnssiAdPrivilegedGpo -Account $dns -DomainDn $domainDn -ProtocolEvidence $evidence

    Returns the GPOs applied to the accounts.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Account,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [Parameter(Mandatory)]
        [object] $ProtocolEvidence,

        [AllowEmptyCollection()]
        [string[]] $SiteDn = @()
    )

    $container = @(Get-MtAnssiAdParentContainer -DistinguishedName $Account -DomainDn $DomainDn) +
    @($DomainDn)
    $containerObject = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $container `
            -Attribute @('gPLink', 'gPOptions') -ProtocolEvidence $ProtocolEvidence)
    $result = Get-MtAnssiAdAppliedGpo -DistinguishedName $Account -Container $containerObject `
        -DomainDn $DomainDn
    # These two hold a link by default, so none means that the attribute is not readable.
    $noLink = @($containerObject | Where-Object {
            $_.DistinguishedName -in $DomainDn, "OU=Domain Controllers,$DomainDn" -and
            $null -ne $_.Attribute -and -not @($_.Attribute['gPLink'])[0] })
    $applied = @($result.Gpo)
    $inside = @($applied | Where-Object {
            Test-MtAnssiAdDnInDomain -DistinguishedName $_.DistinguishedName -DomainDn $DomainDn
        })
    # Which containers and sites link each GPO, from the gPLink values already read.
    $linkedAt = @{}
    foreach ($containerItem in $containerObject) {
        if ($null -eq $containerItem.Attribute) { continue }
        $link = ConvertFrom-MtAnssiAdGpLink -Value ([string]@($containerItem.Attribute['gPLink'])[0])
        foreach ($item in $link.Link) {
            if ($item.Disabled) { continue }
            [string[]]$existing = if ($linkedAt.ContainsKey($item.Gpo)) { @($linkedAt[$item.Gpo]) } else { @() }
            $linkedAt[$item.Gpo] = @($existing + @($containerItem.DistinguishedName) |
                Select-Object -Unique)
        }
    }
    $site = Get-MtAnssiAdSiteGpo -SiteDn $SiteDn -ProtocolEvidence $ProtocolEvidence
    foreach ($gpoDnKey in @($site.ByGpo.Keys)) {
        $linkedAt[$gpoDnKey] = @(@($linkedAt[$gpoDnKey]) + @($site.ByGpo[$gpoDnKey]) |
            Select-Object -Unique)
    }
    $siteInside, $siteOutside = $site.Gpo.Where({
            Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $DomainDn }, 'Split')
    $gpoDn = @(@($inside | ForEach-Object { $_.DistinguishedName }) + @($siteInside) |
            Sort-Object -Unique)
    $gpo = @(Get-MtAnssiAdObjectSecurity -DistinguishedName $gpoDn `
            -Attribute @('displayName') -ProtocolEvidence $ProtocolEvidence)
    $named = foreach ($item in $gpo) {
        $copy = $item.PSObject.Copy()
        $displayName = ''
        if ($null -ne $item.Attribute) {
            $displayName = [string]@($item.Attribute['displayName'])[0]
        }
        $copy | Add-Member -NotePropertyName DisplayName -NotePropertyValue $displayName
        $copy | Add-Member -NotePropertyName LinkedAt `
            -NotePropertyValue ([string[]]@($linkedAt[[string]$item.DistinguishedName] |
                    Where-Object { $_ }))
        $copy
    }

    $outside = @($applied | ForEach-Object { $_.DistinguishedName } |
            Where-Object { $_ -notin $inside.DistinguishedName })
    return [PSCustomObject]@{
        Gpo             = @($named)
        OutsideAccount  = $result.OutsideAccount
        OutsideGpoCount = @($outside + @($siteOutside) | Sort-Object -Unique).Count
        UnreadLink      = @($result.UnreadLink) + @($site.UnreadLink)
        NoLink          = [string[]]@($noLink | ForEach-Object { $_.DistinguishedName })
        MissingContainer = $result.MissingContainer
    }
}
