function Get-MtAnssiAdAddedUnread {
    <#
    .SYNOPSIS
    Lists what a check of certificate templates could not assess, and what no CA publishes.

    .DESCRIPTION
    Joins the selected templates and the templates with a problem that the selection left out
    (ConvertTo-MtAnssiAdUnreadTemplate), then drops those that no CA publishes, which can issue
    no certificate (Split-MtAnssiAdUnreadTemplate), adds the published names that match no
    template, the OID objects and the CAs that were not read, and, when a CA returned no list of
    templates, the templates that were left out as unpublished only for that reason
    (Get-MtAnssiAdUnknownPublicationRow). Without a CA, none read and none hidden, nothing is
    issued and the list is empty.

    Returns Unread and NotPublishedCount (the unread templates that no CA publishes).

    .PARAMETER Read
    The result of Read-MtAnssiAdPkiTemplateObject.

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .PARAMETER Selected
    The templates that the selection of the kind returned.

    .PARAMETER Link
    The result of Get-MtAnssiAdOidGroupLink.

    .PARAMETER Row
    The rows of Get-MtAnssiAdEnrollmentFinding.

    .PARAMETER Ca
    The result of Get-MtAnssiAdCaListState.

    .EXAMPLE
    Get-MtAnssiAdAddedUnread -Read $read -TemplateProfile $profiles -Selected $selected `
        -Link $link -Row $row -Ca $ca

    Returns the rows and the count.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Read,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $TemplateProfile,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Selected,
        [Parameter(Mandatory)] [object] $Link,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Row,
        [Parameter(Mandatory)] [object] $Ca
    )

    $hidden = Get-MtAnssiAdUnselectedProblemTemplate -TemplateProfile $TemplateProfile `
        -Selected $Selected
    $unread = @(ConvertTo-MtAnssiAdUnreadTemplate -Template (@($Selected) + @($hidden)))
    $split = Split-MtAnssiAdUnreadTemplate -Unread $unread -Publication $Read.Publication
    $missing = @(Get-MtAnssiAdMissingTemplate -EnrollmentService $Read.EnrollmentService `
            -Template $Read.Template)
    $all = @($split.Keep) + $missing + @($Link.Unread) + @($Ca.Unread)
    if ($Ca.NoListCount -gt 0) {
        $all += @(Get-MtAnssiAdUnknownPublicationRow -Row $Row -NotPublished $split.NotPublished)
    }
    if ($Ca.IsNone) { $all = @() }
    return [PSCustomObject]@{ Unread = $all; NotPublishedCount = $split.NotPublishedCount }
}
