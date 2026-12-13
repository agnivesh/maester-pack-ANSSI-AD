function Test-MtAnssiAdRootPathGroup {
    <#
    .SYNOPSIS
    Tells whether a membership may be followed up through a group of the domain.

    .DESCRIPTION
    Only a group known to be a security group enters the access token of its members
    (Get-MtAnssiAdGroupTokenState), and a group of ordinary accounts (Test-MtAnssiAdBroadSid)
    never makes its members expected. Returns $false for any other group.

    .PARAMETER Entry
    The entry of the group in the index of Get-MtAnssiAdDirectoryIndex.

    .EXAMPLE
    Test-MtAnssiAdRootPathGroup -Entry $index.ByDn[$dn]

    Returns $false for a distribution group.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Entry
    )

    return (Get-MtAnssiAdGroupTokenState -Group $Entry.Item) -eq 'Yes' -and
    -not (Test-MtAnssiAdBroadSid -Sid ([string]$Entry.Sid))
}
