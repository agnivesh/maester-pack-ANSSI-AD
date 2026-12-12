function Get-MtAnssiAdEmptyForestGroupNote {
    <#
    .SYNOPSIS
    Names Schema Admins and Enterprise Admins when they were returned without members.

    .DESCRIPTION
    ANSSI asks that both groups be empty outside the operations that need them, so a missing
    member list is taken as an empty group when Administrators and Domain Admins do show members:
    the identity can then read the members of protected groups. A restriction on one of the two
    groups alone would go unnoticed, and the note says so. Returns the note, or an empty string
    when the domain does not hold the groups, they show members, or Administrators or Domain
    Admins shows none (the list is then incomplete anyway).

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount, with Index, NoMember and DomainSid.

    .EXAMPLE
    Get-MtAnssiAdEmptyForestGroupNote -Result $result

    Returns '' or the note.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Result
    )

    if ($null -eq $Result.NoMember) { return '' }
    if (@(Get-MtAnssiAdUnreadCoreGroup -Result $Result).Count -gt 0) { return '' }
    $names = foreach ($rid in 518, 519) {
        $item = $Result.Index.BySid["$($Result.DomainSid)-$rid"].Item
        if ($null -ne $item -and $Result.NoMember.Contains([string]$item.DistinguishedName)) {
            Get-MtSafeMarkdown ([string]$item.Name)
        }
    }
    return -join @($names | ForEach-Object {
            "$_ returned no member and was taken as empty: a restriction on reading the members " +
            'of that group alone would go unnoticed. '
        })
}
