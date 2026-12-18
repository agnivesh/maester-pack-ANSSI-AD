function Get-MtAnssiAdHiddenCaEntry {
    <#
    .SYNOPSIS
    Lists the objects below CN=Enrollment Services that hide their class.

    .DESCRIPTION
    An object that hides its class can be a CA whose list of published templates was not read, so
    the templates that no other CA publishes may be published after all. Returns one row with
    DistinguishedName, Name and Problem for each such object.

    The container CN=Enrollment Services itself is not a CA and is left out
    (Get-MtAnssiAdCaListState says why it matters when it hides its class).

    .PARAMETER EnrollmentService
    The objects as Select-MtAnssiAdObjectOfClass returns them for the class pKIEnrollmentService.

    .PARAMETER ContainerDn
    The distinguished name of CN=Enrollment Services, compared without regard to case.

    .EXAMPLE
    Get-MtAnssiAdHiddenCaEntry -EnrollmentService $read.EnrollmentService -ContainerDn $dn

    Returns the rows to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService,

        [string] $ContainerDn = ''
    )

    foreach ($item in $EnrollmentService) {
        if (@($item.ObjectClass).Count -gt 0 -or $item.DistinguishedName -ieq $ContainerDn) {
            continue
        }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName; Name = $item.Name
            Problem           = 'The class of the object was not returned, so the list of ' +
            'templates of a CA may be missing.'
        }
    }
}
