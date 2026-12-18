function Get-MtAnssiAdAddedTemplateAssessment {
    <#
    .SYNOPSIS
    Finds who outside the trusted set may enroll in templates of one weakness (ESC2, ESC3, ESC13).

    .DESCRIPTION
    Reads the PKI objects (Read-MtAnssiAdPkiTemplateObject), selects the templates of the kind
    asked, and lists the enrollment rights of principals outside the trusted set
    (Get-MtAnssiAdEnrollmentRight). A right is a finding when a CA publishes the template and no
    approval is needed: the other templates are counted in HeldCount (approval) and
    UnpublishedCount, and are no finding, since the attack does not work as the template is. A
    finding has Level 2, and GroupDn, the groups that the template gives (kind OidGroup).

    Returns Judged (templates assessed, without those that need an approval), Finding, Unread
    (templates that could not be assessed, each with Problem: unread attributes, owner,
    permissions or class, a published name that matches no template, an OID object whose class
    is hidden, a CA whose class is hidden, or the container of the CAs when it was not read),
    HeldCount, UnpublishedCount, CaCount (the CAs read), PolicyNote
    (Get-MtAnssiAdUnlinkedPolicyNote), Publication and CertificateFailure. Throws when a search
    fails. A template that was not read and that no CA publishes
    is only counted in UnreadUnpublished (Split-MtAnssiAdUnreadTemplate). Without a CA (the
    container read, none read, none hidden) nothing is issued, so Unread is empty.

    A template whose owner, permissions or class were not read is in Unread whatever its kind: an
    object that hides its class can hide its usage and its policies, so that it looks of no kind.

    .PARAMETER AdState
    The collected state, with RootDSE and ProtocolEvidence.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid).

    .PARAMETER Kind
    AnyPurpose (ESC2), EnrollmentAgent (ESC3) or OidGroup (ESC13).

    .EXAMPLE
    Get-MtAnssiAdAddedTemplateAssessment -AdState $adState -TrustedSid $trusted -Kind AnyPurpose

    Returns the templates judged and the enrollment rights of untrusted principals on them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $AdState,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid,

        [Parameter(Mandatory)]
        [ValidateSet('AnyPurpose', 'EnrollmentAgent', 'OidGroup')]
        [string] $Kind
    )

    $read = Read-MtAnssiAdPkiTemplateObject -AdState $AdState
    $profiles = @(ConvertTo-MtAnssiAdTemplateProfile -Template $read.Template)
    $oid = @($read.Oid | Where-Object { $Kind -eq 'OidGroup' })
    $link = Get-MtAnssiAdOidGroupLink -OidObject $oid -ContainerDn $read.OidContainer
    $selected = @(Select-MtAnssiAdTemplateByKind -Kind $Kind -TemplateProfile $profiles `
            -Link $link.Group)
    $byDn = @{}
    foreach ($item in $read.Template) { $byDn[$item.DistinguishedName] = $item }
    $judged = @($selected | Where-Object {
            -not $_.Problem -and -not $_.Unread -and $null -ne $byDn[$_.DistinguishedName].Ace
        })
    $rights = @(Get-MtAnssiAdEnrollmentRight -TrustedSid $TrustedSid `
            -Object @($judged | ForEach-Object { $byDn[$_.DistinguishedName] }))
    $row = @(Get-MtAnssiAdEnrollmentFinding -Right $rights -Template $judged `
            -Publication $read.Publication)
    Add-MtAnssiAdAddedFindingDetail -Row $row -Template $judged
    $open = @($judged | Where-Object { -not $_.ApprovalRequired })
    $isPublished = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(Get-MtAnssiAdPublishedTemplateName -Template $open `
                -Publication $read.Publication), [System.StringComparer]::OrdinalIgnoreCase)
    $hidden = Get-MtAnssiAdUnselectedProblemTemplate -TemplateProfile $profiles -Selected $selected
    $unread = @(ConvertTo-MtAnssiAdUnreadTemplate -Template (@($selected) + @($hidden)))
    $split = Split-MtAnssiAdUnreadTemplate -Unread $unread -Publication $read.Publication
    $missing = @(Get-MtAnssiAdMissingTemplate -EnrollmentService $read.EnrollmentService `
            -Template $read.Template)
    $ca = Get-MtAnssiAdCaListState -EnrollmentService $read.EnrollmentService `
        -ContainerDn $read.CaContainer -IsContainerRead $read.IsCaContainerRead
    $allUnread = @($split.Keep) + $missing + @($link.Unread) + @($ca.Unread)
    if ($ca.IsNone) { $allUnread = @() }
    return [PSCustomObject]@{
        Judged             = @($open | Where-Object { $isPublished.Contains($_.DistinguishedName) })
        Finding            = @($row | Where-Object { $_.Published -and -not $_.ApprovalRequired })
        Unread             = $allUnread
        CaCount            = $ca.CaCount
        CaNote             = $ca.Note
        UnreadUnpublished  = $split.NotPublishedCount
        PolicyNote         = Get-MtAnssiAdUnlinkedPolicyNote -Known $link.Known `
            -Publication $read.Publication -TemplateProfile @($profiles |
                Where-Object { $Kind -eq 'OidGroup' })
        HeldCount          = @($judged | Where-Object { $_.ApprovalRequired }).Count
        UnpublishedCount   = @($open | Where-Object {
                -not $isPublished.Contains($_.DistinguishedName) }).Count
        Publication        = $read.Publication
        CertificateFailure = $read.CertificateFailure
    }
}
