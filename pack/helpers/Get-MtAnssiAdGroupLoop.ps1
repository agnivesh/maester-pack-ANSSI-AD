function Get-MtAnssiAdGroupLoop {
    <#
    .SYNOPSIS
    Finds the loops in group nesting among the groups the pack read.

    .DESCRIPTION
    Builds the nesting graph from the member attribute of each group, keeping the members that
    are groups of the input (distinguished names compared without regard to case), and returns
    its cycles: sets of groups that are, through nesting, members of each other, and groups that
    are members of themselves. Each loop is returned once, as its groups sorted by name; the
    loops are sorted by the name of their first group. A group is named by its name attribute,
    or by its distinguished name when the name was not read.

    .PARAMETER Group
    The groups, as rows of Search-MtAnssiAdLdap with the attributes name and member.

    .EXAMPLE
    Get-MtAnssiAdGroupLoop -Group $rows

    Returns one object per loop, with Group (the groups in it, each with Name and
    DistinguishedName) and the DistinguishedName of its first group.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Group
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $byDn = @{}
    foreach ($item in $Group) {
        $name = [string]@($item.Attribute['name'])[0]
        if (-not $name) { $name = [string]$item.DistinguishedName }
        $byDn[[string]$item.DistinguishedName] = [pscustomobject]@{
            Name              = $name
            DistinguishedName = [string]$item.DistinguishedName
        }
    }

    $forward = @{}
    $reverse = @{}
    foreach ($item in $Group) {
        $parent = [string]$item.DistinguishedName
        $members = @($item.Attribute['member'] | Where-Object { $byDn.ContainsKey([string]$_) })
        $forward[$parent] = @($members | ForEach-Object { $byDn[[string]$_].DistinguishedName })
        foreach ($child in $forward[$parent]) {
            if (-not $reverse.ContainsKey($child)) {
                $reverse[$child] = [System.Collections.Generic.List[string]]::new()
            }
            $reverse[$child].Add($parent)
        }
    }

    $order = @(Get-MtAnssiAdDepthFirstOrder -Node @($forward.Keys) -Edge $forward)
    $cycles = @(Get-MtAnssiAdStrongComponent -Order $order -Forward $forward -Reverse $reverse)
    $loops = foreach ($cycle in $cycles) {
        $members = @($cycle | ForEach-Object { $byDn[$_] } | Sort-Object -Property Name)
        [pscustomobject]@{ Group = $members; DistinguishedName = $members[0].DistinguishedName }
    }
    return @($loops | Sort-Object -Property { $_.Group[0].Name })
}
