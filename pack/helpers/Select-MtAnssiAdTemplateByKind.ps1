function Select-MtAnssiAdTemplateByKind {
    <#
    .SYNOPSIS
    Selects the templates of the weakness asked: ESC2, ESC3 or ESC13.

    .DESCRIPTION
    Calls Select-MtAnssiAdAnyPurposeTemplate, Select-MtAnssiAdEnrollmentAgentTemplate or
    Select-MtAnssiAdOidGroupTemplate.

    .PARAMETER Kind
    AnyPurpose (ESC2), EnrollmentAgent (ESC3) or OidGroup (ESC13).

    .PARAMETER TemplateProfile
    The rows of ConvertTo-MtAnssiAdTemplateProfile.

    .PARAMETER Link
    The Group table of Get-MtAnssiAdOidGroupLink, for the kind OidGroup.

    .EXAMPLE
    Select-MtAnssiAdTemplateByKind -Kind AnyPurpose -TemplateProfile $profiles -Link @{}

    Returns the profiles to judge.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('AnyPurpose', 'EnrollmentAgent', 'OidGroup')]
        [string] $Kind,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $TemplateProfile,

        [Parameter(Mandatory)]
        [hashtable] $Link
    )

    switch ($Kind) {
        'AnyPurpose' { Select-MtAnssiAdAnyPurposeTemplate -TemplateProfile $TemplateProfile }
        'EnrollmentAgent' {
            Select-MtAnssiAdEnrollmentAgentTemplate -TemplateProfile $TemplateProfile }
        'OidGroup' {
            Select-MtAnssiAdOidGroupTemplate -TemplateProfile $TemplateProfile -Link $Link }
    }
}
