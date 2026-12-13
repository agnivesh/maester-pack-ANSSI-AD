function Read-MtAnssiAdMemberReference {
    <#
    .SYNOPSIS
    Reads with their SIDs the members of the privileged groups that hold one of the given members.

    .DESCRIPTION
    Reads the member attribute again (Search-MtAnssiAdDnReference), only of the groups walked
    whose list holds at least one of the names. Throws when a search fails.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Group and MemberMap.

    .PARAMETER Member
    The distinguished names to look for.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdMemberReference -Result $result -Member $outside -Evidence $evidence

    Returns every member of these groups, each with DistinguishedName and Sid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [string[]] $Member,
        [Parameter(Mandatory)] [object] $Evidence
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new(
        $Member, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $Result.Group) {
        if (-not $wanted.Overlaps([string[]]@($Result.MemberMap[$group]))) { continue }
        (Search-MtAnssiAdDnReference -Evidence $Evidence -SearchBase $group -Scope Base `
            -Filter '(objectClass=*)' -Attribute 'member').Reference
    }
}
