function Format-MtAnssiAdOidGroupLine {
    <#
    .SYNOPSIS
    Says, for each group that a template gives, whether it is in the privileged set.

    .DESCRIPTION
    Returns one markdown list line per group, sorted by distinguished name: the group is in the
    privileged set, or not, or it is not among the collected groups (it belongs to another
    domain, or Maester did not return it), and its rights are then not known. The line for a
    group outside the set says that the list is incomplete when it is, since the group may then
    be privileged after all.

    .PARAMETER GroupDn
    The distinguished names of the groups.

    .PARAMETER Name
    A table from the distinguished name of a collected group to its name.

    .PARAMETER Scope
    A table from the distinguished name of a collected group to its scope (Universal, Global,
    DomainLocal). Microsoft demands a universal security group without members for a link; a
    group of another scope is reported with the warning that the link may have no effect.

    .PARAMETER Privileged
    The set of the distinguished names of the privileged groups.

    .PARAMETER IsListComplete
    Whether the list of privileged accounts and groups is complete.

    .EXAMPLE
    Format-MtAnssiAdOidGroupLine -GroupDn $dn -Name $name -Scope $scope -Privileged $set `
        -IsListComplete $true

    Returns the lines.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string[]] $GroupDn,

        [Parameter(Mandatory)]
        [hashtable] $Name,

        [Parameter(Mandatory)]
        [hashtable] $Scope,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $Privileged,

        [Parameter(Mandatory)]
        [bool] $IsListComplete
    )

    foreach ($dn in ($GroupDn | Sort-Object)) {
        $label = Get-MtSafeMarkdown (@($Name[$dn], $dn).Where({ $_ }, 'First')[0])
        $warning = ''
        if ($Scope[$dn] -and $Scope[$dn] -ne 'Universal') {
            $warning = " It is a $($Scope[$dn]) group, not a universal one: Microsoft demands a " +
            'universal security group without members for a link, so the link may have no ' +
            'effect. This was not verified, and the template is reported all the same.'
        }
        if (-not $Name.ContainsKey($dn)) {
            "- ${label}: not among the collected groups (another domain, or not returned): " +
            'its rights are not known.'
        } elseif ($Privileged.Contains($dn)) {
            "- ${label}: in the privileged set, so a certificate of such a template gives " +
            "administrator rights.$warning"
        } elseif ($IsListComplete) {
            "- ${label}: not in the privileged set that was read.$warning"
        } else {
            "- ${label}: not in the privileged set that was read, which is incomplete.$warning"
        }
    }
}
