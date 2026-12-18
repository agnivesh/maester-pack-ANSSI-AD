function Get-MtAnssiAdCaListState {
    <#
    .SYNOPSIS
    Tells how many CAs were read, and whether the list of CAs is open.

    .DESCRIPTION
    No CA can be concluded only when the container CN=Enrollment Services came back with its
    class: the container exists in a forest without AD CS too. When it did not, or hides its
    class, the list of CAs was not read, and one row with that Problem is returned. An object
    below the container that hides its class may be a CA (Get-MtAnssiAdHiddenCaEntry) and is
    returned as a row too. A container that is readable but whose children are hidden by a deny
    on List Contents cannot be noticed.

    Returns CaCount (the CAs read), Unread (the rows) and IsNone: no CA, and nothing open.

    .PARAMETER EnrollmentService
    The objects as Select-MtAnssiAdObjectOfClass returns them for the class pKIEnrollmentService.

    .PARAMETER ContainerDn
    The distinguished name of CN=Enrollment Services.

    .PARAMETER IsContainerRead
    Whether the container came back with its class.

    .EXAMPLE
    Get-MtAnssiAdCaListState -EnrollmentService $service -ContainerDn $dn -IsContainerRead $true

    Returns the state.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService,

        [Parameter(Mandatory)]
        [string] $ContainerDn,

        [Parameter(Mandatory)]
        [bool] $IsContainerRead
    )

    $unread = @(Get-MtAnssiAdHiddenCaEntry -EnrollmentService $EnrollmentService `
            -ContainerDn $ContainerDn)
    if (-not $IsContainerRead) {
        $unread += [PSCustomObject]@{
            DistinguishedName = $ContainerDn; Name = 'Enrollment Services'
            Problem           = 'The container of the CAs was not returned, or hides its ' +
            'class, so the list of CAs could not be read.'
        }
    }
    $count = @($EnrollmentService | Where-Object { @($_.ObjectClass).Count -gt 0 }).Count
    return [PSCustomObject]@{
        CaCount = $count; Unread = $unread; IsNone = $count -eq 0 -and $unread.Count -eq 0
    }
}
