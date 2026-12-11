function ConvertTo-MtAnssiAdSilo {
    <#
    .SYNOPSIS
    Turns the authentication policy silos the pack read into objects to judge accounts with.

    .DESCRIPTION
    Returns one object per silo with DistinguishedName, Name, Enforced ('TRUE', 'FALSE', or
    $null when msDS-AuthNPolicySiloEnforced was not returned) and Member (a set of the
    distinguished names in msDS-AuthNPolicySiloMembers, without regard to case, or $null when
    the attribute was not returned: Active Directory leaves out an attribute the identity cannot
    read, so an empty list cannot be told from an unreadable one).

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for (objectClass=msDS-AuthNPolicySilo).

    .EXAMPLE
    ConvertTo-MtAnssiAdSilo -Row $rows

    Returns the silos.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    foreach ($item in $Row) {
        $enforced = [string]@($item.Attribute['msDS-AuthNPolicySiloEnforced'])[0]
        $member = $null
        if ($item.Attribute.ContainsKey('msDS-AuthNPolicySiloMembers')) {
            $member = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@($item.Attribute['msDS-AuthNPolicySiloMembers']),
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        [pscustomobject]@{
            DistinguishedName = [string]$item.DistinguishedName
            Name              = [string]@($item.Attribute['name'])[0]
            Enforced          = if ($enforced) { $enforced.ToUpperInvariant() } else { $null }
            Member            = $member
        }
    }
}
