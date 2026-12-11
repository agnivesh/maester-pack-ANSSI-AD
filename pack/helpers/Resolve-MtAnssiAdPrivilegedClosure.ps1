function Resolve-MtAnssiAdPrivilegedClosure {
    <#
    .SYNOPSIS
    Resolves every account that the privileged groups reach.

    .DESCRIPTION
    Runs Get-MtAnssiAdGroupReach for each privileged group and merges the accounts with
    ConvertTo-MtAnssiAdPrivilegedAccount. Returns Account, Unresolved (each distinguished name
    that could not be followed, with the privileged groups it was found under), Group (every
    group walked) and UnknownPrimaryGroup (the number of users and computers whose primary
    group was not read). Unresolved members and unknown primary groups mean that the list of
    accounts may be incomplete: a check must then not pass on it.

    .PARAMETER RootGroup
    The privileged groups, as collected for the Groups category.

    .PARAMETER MemberMap
    A hashtable from the distinguished name of each group to its members.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Resolve-MtAnssiAdPrivilegedClosure -RootGroup $roots -MemberMap $map.Member -Index $index

    Returns the privileged accounts and what could not be resolved.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $RootGroup,

        [Parameter(Mandatory)]
        [hashtable] $MemberMap,

        [Parameter(Mandatory)]
        [hashtable] $Index
    )

    $hits = [System.Collections.Generic.List[object]]::new()
    $missing = [ordered]@{}
    $groupDn = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($root in $RootGroup) {
        $name = [string]$root.Name
        $reach = Get-MtAnssiAdGroupReach -GroupDn ([string]$root.DistinguishedName) `
            -MemberMap $MemberMap -Index $Index
        foreach ($hit in $reach.Account) {
            $hits.Add([pscustomobject]@{ Entry = $hit.Entry; Group = $name; Link = $hit.Link })
        }
        $groupDn.UnionWith([string[]]$reach.Group)
        foreach ($dn in $reach.Unresolved) {
            $key = $dn.ToLowerInvariant()
            if (-not $missing.Contains($key)) {
                $missing[$key] = [pscustomobject]@{ DistinguishedName = $dn; Group = @() }
            }
            $missing[$key].Group = @($missing[$key].Group + $name | Sort-Object -Unique)
        }
    }

    return [pscustomobject]@{
        Account             = @(ConvertTo-MtAnssiAdPrivilegedAccount -Hit $hits.ToArray())
        Unresolved          = @($missing.Values)
        Group               = [string[]]@($groupDn)
        UnknownPrimaryGroup = $Index.UnknownPrimaryGroup.Count
    }
}
