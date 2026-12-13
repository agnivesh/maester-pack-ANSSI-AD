function Get-MtAnssiAdUncollectedGroupMember {
    <#
    .SYNOPSIS
    Returns the group members that Maester did not collect, without those that are trusted.

    .DESCRIPTION
    Such a member may be privileged, for example in another domain, so it is uncertain. A foreign
    security principal carries its SID in its name (Resolve-MtAnssiAdSid): Authenticated Users and
    other principals that stand for ordinary accounts are certain, and trusted ones are left
    out. Any other member is shown by its distinguished name.

    .PARAMETER DistinguishedName
    The distinguished names of the members.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected.

    .EXAMPLE
    Get-MtAnssiAdUncollectedGroupMember -DistinguishedName $reach.Unresolved -TrustedSid $trusted

    Returns one row per member with Member, Sid and Uncertain.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    foreach ($item in @(Resolve-MtAnssiAdSid -DistinguishedName $DistinguishedName -Lookup @{})) {
        $sid = if ($item.Sid) { $item.Sid } else { $item.DistinguishedName }
        if ($TrustedSid.Contains($sid)) { continue }
        [pscustomobject]@{
            Member    = $item.DistinguishedName
            Sid       = $sid
            Uncertain = -not (Test-MtAnssiAdBroadSid -Sid $sid)
        }
    }
}
