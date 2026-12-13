function Get-MtAnssiAdMissingTemplate {
    <#
    .SYNOPSIS
    Names the published certificate templates that were not among the templates read.

    .DESCRIPTION
    The certificateTemplates attribute of an enrollment service names the templates its CA issues
    from. A name that matches no template directly below CN=Certificate Templates belongs to a
    template that was deleted, or that is hidden from the identity that read: its enrollment
    rights are not known. Returns one object per such name, once, in the form of the rows of
    Get-MtAnssiAdAuthenticationTemplate with Unread set and the reason in Problem. Names are
    compared without regard to case.

    .PARAMETER EnrollmentService
    The enrollment services, with certificateTemplates in their Attribute table.

    .PARAMETER Template
    The templates read, with Name and DistinguishedName.

    .EXAMPLE
    Get-MtAnssiAdMissingTemplate -EnrollmentService $services -Template $templates

    Returns the templates to count as not assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    # A CA loads its templates from this container only, and not from containers below it.
    $place = '^CN=(?:[^,\\]|\\.)+,CN=Certificate Templates,CN=Public Key Services,CN=Services,'
    $inPlace = @($Template | Where-Object { $_.DistinguishedName -match $place })
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($inPlace | ForEach-Object { [string]$_.Name }),
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($service in $EnrollmentService) {
        foreach ($name in $service.Attribute['certificateTemplates']) {
            if (-not $name -or -not $seen.Add([string]$name)) { continue }
            [PSCustomObject]@{
                DistinguishedName = ''
                Name              = [string]$name
                ApprovalRequired  = $false
                Unread            = $true
                Problem           = 'A CA publishes it, but it was not found.'
            }
        }
    }
}
