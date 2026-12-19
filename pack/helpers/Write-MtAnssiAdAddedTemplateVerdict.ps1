function Write-MtAnssiAdAddedTemplateVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of certificate templates beyond the ANSSI checklist.

    .DESCRIPTION
    Reads the templates of one kind (Read-MtAnssiAdAddedTemplate) and gives the rows to
    Write-MtAnssiAdPermissionVerdict with grade 2 (High): a finding fails the test whatever else
    was not read; without a finding the test is skipped when a template, an OID object or the
    list of objects was not read, and passes otherwise, also when no template of the kind
    exists. The result says how many templates need an approval, which are no finding, and how
    many no CA publishes. Without any CA it passes and says so. For the kind OidGroup it names
    the groups and says whether a CA trusted for logon publishes the template
    (Get-MtAnssiAdPublicationNote).

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext, without Reason.

    .PARAMETER Kind
    AnyPurpose (ESC2), EnrollmentAgent (ESC3), OidGroup (ESC13) or VersionOne (ESC15).

    .PARAMETER Text
    Scope (the templates, in the plural), Risk (what a finding means) and Pass (the sentence of
    a pass, with {0} for the number of templates judged).

    .EXAMPLE
    Write-MtAnssiAdAddedTemplateVerdict -State $adState -Context $context -Kind AnyPurpose `
        -Text @{ Scope = 'templates'; Risk = '...'; Pass = '{0} templates.' }

    Writes the result and returns $true, $false or $null.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)]
        [ValidateSet('AnyPurpose', 'EnrollmentAgent', 'OidGroup', 'VersionOne')]
        [string] $Kind,
        [Parameter(Mandatory)] [hashtable] $Text
    )

    $read = Read-MtAnssiAdAddedTemplate -State $State -Context $Context -Kind $Kind
    if ($read.Reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $read.Reason
        return $null
    }
    $findings = @($read.Finding)
    Write-Verbose "Templates judged: $($read.Judged.Count), rights to enroll: $($findings.Count)"
    $risk = $Text.Risk
    if ($Kind -eq 'OidGroup') {
        $certain = @($findings | Where-Object {
                -not (Get-MtAnssiAdRightDoubt -Context $Context -Row $_) })
        $risk += (Add-MtAnssiAdOidGroupDetail -Context $Context -Finding $findings) +
        (Get-MtAnssiAdPublicationNote -Finding $certain)
    }
    $note = $read.Note
    if ($read.HeldCount -gt 0) {
        $note += " $($read.HeldCount) templates of this kind need a manager approval or " +
        'authorized signatures: they are no finding, since a request is not issued by itself.'
    }
    if ($read.UnpublishedCount -gt 0) {
        $note += " $($read.UnpublishedCount) templates of this kind are published by no CA: " +
        'they are no finding until one does.'
    }
    if ($read.UnreadUnpublished -gt 0) {
        $note += " $($read.UnreadUnpublished) templates that were not read are published by no " +
        'CA: they were not read, and are counted with the unpublished ones.'
    }
    $note += ' An attribute that the identity may not read looks like one that is not set: the ' +
    'directory omits it, and it cannot be told apart.'
    $pass = $Text.Pass -f $read.Judged.Count
    if ($read.CaCount -eq 0) {
        $pass = 'No enterprise CA was found (no enrollment service below CN=Enrollment ' +
        'Services, which was read), so no certificate template is issued. A CA hidden by ' +
        'a deny on List Contents cannot be noticed.'
    }
    return Write-MtAnssiAdPermissionVerdict -Context $Context -Finding $findings -AllowNone `
        -Object $read.Object -Gap $read.Gap -ReadNote $note -Grade 2 -Text @{
        Scope = $Text.Scope
        Risk  = $risk
        Pass  = $pass
    }
}
