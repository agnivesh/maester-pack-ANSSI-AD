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

    .PARAMETER Privileged
    The set of the distinguished names of the privileged groups.

    .PARAMETER IsListComplete
    Whether the list of privileged accounts and groups is complete.

    .EXAMPLE
    Format-MtAnssiAdOidGroupLine -GroupDn $dn -Name $name -Privileged $set -IsListComplete $true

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
        [System.Collections.Generic.HashSet[string]] $Privileged,

        [Parameter(Mandatory)]
        [bool] $IsListComplete
    )

    foreach ($dn in ($GroupDn | Sort-Object)) {
        $label = Get-MtSafeMarkdown (@($Name[$dn], $dn).Where({ $_ }, 'First')[0])
        if (-not $Name.ContainsKey($dn)) {
            "- ${label}: not among the collected groups (another domain, or not returned): " +
            'its rights are not known.'
        } elseif ($Privileged.Contains($dn)) {
            "- ${label}: in the privileged set, so a certificate of such a template gives " +
            'administrator rights.'
        } elseif ($IsListComplete) {
            "- ${label}: not in the privileged set that was read."
        } else {
            "- ${label}: not in the privileged set that was read, which is incomplete."
        }
    }
}
