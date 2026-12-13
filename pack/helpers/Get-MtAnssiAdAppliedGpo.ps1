function Get-MtAnssiAdAppliedGpo {
    <#
    .SYNOPSIS
    Lists the group policy objects that apply to directory objects through their containers.

    .DESCRIPTION
    For each object, builds the chain of its containers up to the domain root and keeps the GPOs
    that Select-MtAnssiAdLinkedGpo finds on it; objects in the same container share one chain,
    which is worked out once. Returns Gpo, one row per GPO with its distinguished name and the
    number of objects it applies to, the GPO most often applied first, and OutsideAccount, the
    objects of other domains (Test-MtAnssiAdDnInDomain): their containers are not in this domain,
    so the caller counts them as not assessed. UnreadLink names the containers of these chains
    whose gPLink was not read to its end: more GPOs may apply. MissingContainer names the
    containers of a chain that are not among those given, or were not found when they were read
    (Attribute is $null). The GPOs of such a chain are left out, since the links and the
    inheritance above and below are not known, and the caller must say so; the other chains are
    kept.

    .PARAMETER DistinguishedName
    The objects, for example the privileged accounts.

    .PARAMETER Container
    The containers read with Get-MtAnssiAdObjectSecurity and the gPLink and gPOptions attributes,
    the domain root included.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdAppliedGpo -DistinguishedName $accounts -Container $containers -DomainDn $domainDn

    Returns rows with DistinguishedName and Count in Gpo.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Container,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $byDn = @{}
    foreach ($item in $Container.Where({ $null -ne $_.Attribute })) {
        $byDn[[string]$item.DistinguishedName] = $item
    }
    $inside, $outside = $DistinguishedName.Where({
            Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $DomainDn
        }, 'Split')
    $byParent = @{}
    foreach ($name in $inside) {
        $parent = [string]([regex]'(?<=(?:^|[^\\])(?:\\\\)*),').Split($name, 2)[1]
        if (-not $byParent.ContainsKey($parent)) {
            $byParent[$parent] = @{ Sample = $name; Count = 0 }
        }
        $byParent[$parent].Count++
    }

    $count = @{}
    $missing = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $used = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $byParent.Values) {
        $chainDn = @(Get-MtAnssiAdParentContainer -DistinguishedName @($group.Sample) `
                -DomainDn $DomainDn) + @($DomainDn)
        $lost = @($chainDn | Where-Object { -not $byDn.ContainsKey($_) })
        if ($lost.Count -gt 0) { $missing.UnionWith([string[]]$lost); continue }
        $used.UnionWith([string[]]$chainDn)
        $gpo = @(Select-MtAnssiAdLinkedGpo -Chain @($chainDn | ForEach-Object { $byDn[$_] }))
        foreach ($dn in @($gpo | Sort-Object -Unique)) {
            $count[$dn] = $group.Count + [int]$count[$dn]
        }
    }

    $rows = foreach ($key in $count.Keys) {
        [PSCustomObject]@{ DistinguishedName = $key; Count = $count[$key] }
    }
    $mostFirst = @{ Expression = 'Count'; Descending = $true }
    return [PSCustomObject]@{
        Gpo            = @($rows | Sort-Object -Property $mostFirst, DistinguishedName)
        OutsideAccount = [string[]]@($outside)
        MissingContainer = [string[]]@($missing)
        UnreadLink     = [string[]]@($used | Where-Object {
                $value = [string]@($byDn[$_].Attribute['gPLink'])[0]
                (ConvertFrom-MtAnssiAdGpLink -Value $value).Unparsed
            })
    }
}
