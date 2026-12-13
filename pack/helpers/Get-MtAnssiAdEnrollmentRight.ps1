function Get-MtAnssiAdEnrollmentRight {
    <#
    .SYNOPSIS
    Lists the principals outside the trusted set that can enroll in certificate templates.

    .DESCRIPTION
    Runs Get-MtAnssiAdAceControl with its own rules: the Certificate-Enrollment extended right,
    all extended rights, or full control. Autoenrollment, reading, and the rights to change the
    template (which ANSSI-AD-002 reports) do not count, and the Owner rows are left out, since
    owning is a right to change the template. Returns one row per entry with DistinguishedName,
    Name, Sid, Control, Level (1) and IsInherited. Throws for a template whose DACL was not
    read, because its rights are unknown.

    .PARAMETER Object
    The template objects, as returned by Search-MtAnssiAdObjectSecurity.

    .PARAMETER TrustedSid
    The SIDs whose rights are expected (see Select-MtAnssiAdUntrustedSid).

    .EXAMPLE
    Get-MtAnssiAdEnrollmentRight -Object $templates -TrustedSid $trusted

    Returns the enrollment rights held by untrusted principals.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Object,

        [Parameter(Mandatory)]
        [System.Collections.Generic.HashSet[string]] $TrustedSid
    )

    $table = @(
        , @('GenericAll', 0x10000000, '*')
        , @('GenericAll', 0xF01FF, '*')
        , @('Enroll', 0x100, '0e10c968-78fb-11d2-90d4-00c04f79dc55')
        , @('AllExtendedRights', 0x100, '')
    )
    $rule = foreach ($row in $table) {
        [PSCustomObject]@{
            Control = $row[0]; Level = 1; Mask = [uint32]$row[1]; ObjectType = $row[2]
            Class = $null; IgnoreType = $null
        }
    }
    return @(Get-MtAnssiAdAceControl -Object $Object -TrustedSid $TrustedSid -Rule $rule |
            Where-Object { $_.Control -ne 'Owner' })
}
