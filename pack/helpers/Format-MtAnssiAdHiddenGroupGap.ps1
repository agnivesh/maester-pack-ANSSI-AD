function Format-MtAnssiAdHiddenGroupGap {
    <#
    .SYNOPSIS
    Says how many objects may be groups of the domain whose nesting was not judged.

    .DESCRIPTION
    Counts the objects of Get-MtAnssiAdHiddenGroupDn. Returns an empty string for none; otherwise a
    sentence with the number, followed by a space. The check must not pass then.

    .PARAMETER Row
    Every row of the search, as Search-MtAnssiAdLdap returns them with memberOf.

    .PARAMETER Picked
    The result of Split-MtAnssiAdClassRow for the class group.

    .PARAMETER State
    The state returned by Get-MtADDomainState, whose ProtocolEvidence names the domain partition
    and whose RootDSE names the configuration partition.

    .EXAMPLE
    Format-MtAnssiAdHiddenGroupGap -Row $rows -Picked $picked -State $adState

    Returns '' when every group of the domain was read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Picked,

        [Parameter(Mandatory)]
        [object] $State
    )

    $count = @(Get-MtAnssiAdHiddenGroupDn -Row $Row -Group $Picked.Row -Hidden $Picked.Hidden `
            -DomainDn $State.ProtocolEvidence.DefaultNamingContext `
            -ConfigurationDn ([string]$State.RootDSE.ConfigurationNamingContext)).Count
    if ($count -eq 0) { return '' }
    return "Not assessed: $count objects that may be groups: they hide their class, or a group " +
    'is a member of them but they were not returned. '
}
