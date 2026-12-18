function Get-MtAnssiAdHiddenCaEntry {
    <#
    .SYNOPSIS
    Lists the objects below CN=Enrollment Services that hide their class.

    .DESCRIPTION
    An object that hides its class can be a CA whose list of published templates was not read, so
    the templates that no other CA publishes may be published after all. Returns one row with
    DistinguishedName, Name and Problem for each such object.

    .PARAMETER EnrollmentService
    The objects as Select-MtAnssiAdObjectOfClass returns them for the class pKIEnrollmentService.

    .EXAMPLE
    Get-MtAnssiAdHiddenCaEntry -EnrollmentService $read.EnrollmentService

    Returns the rows to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService
    )

    foreach ($item in $EnrollmentService) {
        if (@($item.ObjectClass).Count -gt 0) { continue }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName; Name = $item.Name
            Problem           = 'The class of the object was not returned, so the list of ' +
            'templates of a CA may be missing.'
        }
    }
}
