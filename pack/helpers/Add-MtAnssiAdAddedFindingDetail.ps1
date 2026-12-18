function Add-MtAnssiAdAddedFindingDetail {
    <#
    .SYNOPSIS
    Gives the findings on templates beyond the ANSSI checklist their level and their groups.

    .DESCRIPTION
    Sets Level to 2 (High) on each row, and adds GroupDn, the groups that the template of the row
    gives (empty unless the template links an issuance policy to a group).

    .PARAMETER Row
    The rows of Get-MtAnssiAdEnrollmentFinding. They are changed.

    .PARAMETER Template
    The templates judged, with DistinguishedName and, for the kind OidGroup, GroupDn.

    .EXAMPLE
    Add-MtAnssiAdAddedFindingDetail -Row $row -Template $judged

    Changes the rows.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    $group = @{}
    foreach ($item in $Template) { $group[$item.DistinguishedName] = @($item.GroupDn) }
    foreach ($entry in $Row) {
        $entry.Level = 2
        $entry | Add-Member -NotePropertyName GroupDn -NotePropertyValue @(
            $group[$entry.DistinguishedName])
    }
}
