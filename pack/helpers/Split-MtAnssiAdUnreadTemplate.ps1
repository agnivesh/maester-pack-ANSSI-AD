function Split-MtAnssiAdUnreadTemplate {
    <#
    .SYNOPSIS
    Separates the unread templates that a CA may publish from those that no CA publishes.

    .DESCRIPTION
    A template that could not be read but that no CA publishes can issue no certificate, as a
    readable unpublished template is no finding. It stays open (Keep) only when a CA publishes
    it (the test of Get-MtAnssiAdPublishedTemplateName, names compared without regard to case),
    or when its name does not tell. The others are only counted (NotPublishedCount), and listed in
    NotPublished for the caller that cannot rule out a CA whose list was not returned. This is
    safe only while the list of CAs is complete: the caller keeps the result open when
    Get-MtAnssiAdCaListState has an unread row.

    .PARAMETER Unread
    The rows of ConvertTo-MtAnssiAdUnreadTemplate, and the published names that match no
    template (those are published by definition: Get-MtAnssiAdMissingTemplate).

    .PARAMETER Publication
    The result of Get-MtAnssiAdTemplatePublication.

    .EXAMPLE
    Split-MtAnssiAdUnreadTemplate -Unread $rows -Publication $publication

    Returns Keep and NotPublishedCount.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Unread,

        [Parameter(Mandatory)]
        [object] $Publication
    )

    $published = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(Get-MtAnssiAdPublishedTemplateName -Template $Unread -Publication $Publication),
        [System.StringComparer]::OrdinalIgnoreCase)
    $keep = @($Unread | Where-Object {
            -not $_.Name -or $published.Contains([string]$_.DistinguishedName) })
    $dropped = @($Unread | Where-Object { $keep -notcontains $_ })
    return [PSCustomObject]@{
        Keep = $keep; NotPublished = $dropped; NotPublishedCount = $dropped.Count
    }
}
