function Read-MtAnssiAdDefaultGroupMember {
    <#
    .SYNOPSIS
    Adds the members that only memberOf shows to the default groups of ANSSI-AD-079.

    .DESCRIPTION
    The privileged list reads by memberOf only the groups it walks. Group Policy Creator Owners,
    Hyper-V Administrators, Replicator and Read-only Domain Controllers, and the groups nested in
    them, are read here the same way (Expand-MtAnssiAdGroupMember), so that a hidden member
    attribute does not hide a member. Throws when a search fails.

    Returns a copy of the privileged result with its own MemberMap and HiddenCount, which hold the
    result of the read, and a NoMember without the groups that now show a member. The result kept
    for the run, and the other checks, do not change.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, with Index, MemberMap, NoMember, HiddenCount and
    DomainSid.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    $view = Read-MtAnssiAdDefaultGroupMember -Privileged $privileged -Evidence $evidence

    Returns the privileged result with the members found by memberOf.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Privileged,
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence
    )

    $domain = $Privileged.DomainSid
    $root = @('S-1-5-32-578', "$domain-520", 'S-1-5-32-552', "$domain-521" |
            ForEach-Object { $Privileged.Index.BySid[$_] } | Where-Object { $_ } |
            ForEach-Object { [string]$_.Item.DistinguishedName })
    $map = $Privileged.MemberMap.Clone()
    $hidden = Expand-MtAnssiAdGroupMember -Evidence $Evidence -GroupDn $root -MemberMap $map

    $view = $Privileged.PSObject.Copy()
    $view.MemberMap = $map
    $view.HiddenCount = $Privileged.HiddenCount.Clone()
    foreach ($dn in $hidden.Keys) { $view.HiddenCount[$dn] = $hidden[$dn] }
    if ($null -ne $Privileged.NoMember) {
        $view.NoMember = [System.Collections.Generic.HashSet[string]]::new(
            [string[]]@($Privileged.NoMember | Where-Object { @($map[$_]).Count -eq 0 }),
            [System.StringComparer]::OrdinalIgnoreCase)
    }
    return $view
}
