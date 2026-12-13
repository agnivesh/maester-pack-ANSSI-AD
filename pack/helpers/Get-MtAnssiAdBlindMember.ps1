function Get-MtAnssiAdBlindMember {
    <#
    .SYNOPSIS
    Returns the uncollected members of the domain that may be groups with members of their own.

    .DESCRIPTION
    A privileged group can hold a member that Maester did not return. The pack reads every group
    it can see, so a member that the pack sees as a user or with another class holds nobody. One
    that it cannot see, or whose class it cannot read, may be a hidden group: its members are
    not known.

    .PARAMETER DistinguishedName
    The members in the domain that were not collected.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, whose PrimaryGroup has a key for each user
    that the pack read.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdBlindMember -DistinguishedName $inside -Privileged $p -Evidence $evidence

    Returns the distinguished names that may be groups.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $unknown = @($DistinguishedName | Where-Object {
            -not $Privileged.PrimaryGroup.ContainsKey($_) })
    if ($unknown.Count -eq 0) { return }
    $leaf = foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Evidence `
            -DistinguishedName $unknown -Attribute 'objectClass') {
        $class = @($row.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -gt 0 -and 'group' -notin $class) { $row.DistinguishedName }
    }
    $unknown | Where-Object { $_ -notin $leaf }
}
