function Search-MtAnssiAdMemberOf {
    <#
    .SYNOPSIS
    Finds the direct members of several groups by the memberOf attribute of the members.

    .DESCRIPTION
    Searches the domain for the objects whose memberOf names one of the groups, with up to 100
    groups in one filter (Search-MtAnssiAdLdapByDn), and files each object under the groups its
    memberOf values name. Returns a hashtable, whose keys ignore case, from the distinguished
    name of each group to a list of members, empty when none was found. It throws when a search
    throws.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER GroupDn
    The distinguished names of the groups.

    .EXAMPLE
    Search-MtAnssiAdMemberOf -Evidence $adState.ProtocolEvidence -GroupDn $dns

    Returns @{ 'CN=Domain Admins,...' = @('CN=alice,...') }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $GroupDn
    )

    $found = @{}
    foreach ($dn in $GroupDn) { $found[$dn] = [System.Collections.Generic.List[string]]::new() }
    $rows = Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $GroupDn `
        -FilterAttribute 'memberOf' -Attribute 'memberOf'
    foreach ($row in $rows) {
        foreach ($dn in $row.Attribute['memberOf']) {
            if ($dn -and $found.ContainsKey($dn)) { $found[$dn].Add($row.DistinguishedName) }
        }
    }
    return $found
}
