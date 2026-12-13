function Search-MtAnssiAdPrimaryMember {
    <#
    .SYNOPSIS
    Finds the accounts whose primary group is one of the given groups, whatever their class.

    .DESCRIPTION
    The users are read by their class, and an object that hides its objectClass is missed by such
    a search without a trace (MS-ADTS 3.1.1.4.3). The member attribute does not show a primary
    group either, so an account that is privileged only through it could hide. This searches by
    primaryGroupID alone. Returns DistinguishedName and PrimaryGroupId. An account that hides its
    primaryGroupID as well is not found.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .PARAMETER GroupDn
    The distinguished names of the groups. Those of which Maester did not return the SID, and the
    built-in groups, which cannot be a primary group, are left out.

    .EXAMPLE
    Search-MtAnssiAdPrimaryMember -State $adState -GroupDn $walked

    Returns the domain controllers, whose primary group is Domain Controllers, and others.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $GroupDn
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new($GroupDn,
        [System.StringComparer]::OrdinalIgnoreCase)
    $start = "$($State.Domain.DomainSID.Value)-"
    $term = foreach ($group in $State.Groups) {
        $sid = [string]$group.Sid.Value
        if ($sid.StartsWith($start) -and $wanted.Contains([string]$group.DistinguishedName)) {
            "(primaryGroupID=$($sid.Substring($start.Length)))"
        }
    }
    for ($first = 0; $first -lt @($term).Count; $first += 100) {
        $batch = @($term)[$first..([Math]::Min($first + 100, @($term).Count) - 1)]
        foreach ($row in Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
                -Filter "(|$(-join $batch))" -Attribute 'primaryGroupID') {
            $value = @($row.Attribute['primaryGroupID'])[0]
            if (-not $value) { continue }
            [pscustomobject]@{
                DistinguishedName = [string]$row.DistinguishedName; PrimaryGroupId = $value }
        }
    }
}
