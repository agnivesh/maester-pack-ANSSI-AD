function Add-MtAnssiAdOidGroupDetail {
    <#
    .SYNOPSIS
    Names the groups that the reported templates give, and tells whether they are privileged.

    .DESCRIPTION
    Sets DisplayName of each row to the names of the groups its template gives, so that the table
    shows them, and returns a note that says for each group whether it is in the privileged set
    (a privileged group, or a group in one: an empty universal group can be a member of a
    privileged group), or not, or was not found among the collected groups. A group of another
    domain is not collected, and neither is one that Maester did not return: its rights are then
    not known, which the note says. When the list of privileged accounts is incomplete, the note
    says that a group outside the set may still be privileged.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdAddedTemplateAssessment for the kind OidGroup, with GroupDn.

    .EXAMPLE
    Add-MtAnssiAdOidGroupDetail -Context $context -Finding $findings

    Returns the note, starting with a blank line, or an empty string without finding.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Context,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Finding
    )

    $wanted = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Finding | ForEach-Object { $_.GroupDn } | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    if ($wanted.Count -eq 0) { return '' }
    $name = @{}
    $scope = @{}
    $category = @{}
    foreach ($item in $Context.Principal) {
        if ($wanted.Contains([string]$item.DistinguishedName)) {
            $name[[string]$item.DistinguishedName] = [string]$item.Name
            $scope[[string]$item.DistinguishedName] = [string]$item.GroupScope
            $category[[string]$item.DistinguishedName] = [string]$item.GroupCategory
        }
    }
    $privileged = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Context.Privileged.Group | ForEach-Object { [string]$_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $Finding) {
        $label = @($row.GroupDn | ForEach-Object {
                $short = Get-MtAnssiAdDnRelative -DistinguishedName $_
                @($name[$_], $short).Where({ $_ }, 'First')[0]
            }) -join ', '
        $row | Add-Member -NotePropertyName DisplayName -NotePropertyValue "gives $label" -Force
    }
    $line = Format-MtAnssiAdOidGroupLine -GroupDn @($wanted) -Name $name `
        -Scope $scope -Category $category -Privileged $privileged `
        -IsListComplete ([bool]$Context.Privileged.Complete)
    return "`n`nThe groups that the templates give:`n`n" + ($line -join "`n")
}
