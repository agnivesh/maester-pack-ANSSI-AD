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

    A CA that returned neither certificateTemplates nor dNSHostName hid its attributes as a whole:
    the templates it publishes are not known, and it is returned as a row too. A CA that returned
    dNSHostName but no certificateTemplates may publish none, or the identity may not read the
    list: Note says so.

    Returns CaCount (the CAs read), Unread (the rows), Note, NoListCount (the CAs that returned
    no list of templates) and IsNone: no CA, and nothing open.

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
    $note = ''
    $noList = 0
    foreach ($item in @($EnrollmentService | Where-Object { @($_.ObjectClass).Count -gt 0 })) {
        $attribute = $item.Attribute ?? @{}
        if (@($attribute['certificateTemplates'] | Where-Object { $_ }).Count -gt 0) { continue }
        if (@($attribute['dNSHostName'] | Where-Object { $_ }).Count -eq 0) {
            $unread += [PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName; Name = $item.Name
                Problem           = 'The attributes of the CA were not returned, so the ' +
                'templates it publishes are not known.'
            }
        } else {
            $label = Get-MtSafeMarkdown ([string]$item.Name)
            $noList++
            $note += " $label returned no list of templates: it publishes none, or the " +
            'identity may not read it.'
        }
    }
    $count = @($EnrollmentService | Where-Object { @($_.ObjectClass).Count -gt 0 }).Count
    return [PSCustomObject]@{
        CaCount = $count; Unread = $unread; Note = $note
        NoListCount = $noList
        IsNone  = $count -eq 0 -and $unread.Count -eq 0
    }
}
