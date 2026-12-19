function Select-MtAnssiAdTemplateByKind {
    <#
    .SYNOPSIS
    Selects the templates of the weakness asked: ESC2, ESC3, ESC13 or ESC15.

    .DESCRIPTION
    Calls Select-MtAnssiAdAnyPurposeTemplate, Select-MtAnssiAdEnrollmentAgentTemplate,
    Select-MtAnssiAdOidGroupTemplate or Select-MtAnssiAdVersionOneTemplate.

    .PARAMETER Kind
    AnyPurpose (ESC2), EnrollmentAgent (ESC3), OidGroup (ESC13) or VersionOne (ESC15).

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
        [ValidateSet('AnyPurpose', 'EnrollmentAgent', 'OidGroup', 'VersionOne')]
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
        'VersionOne' { Select-MtAnssiAdVersionOneTemplate -TemplateProfile $TemplateProfile }
    }
}
