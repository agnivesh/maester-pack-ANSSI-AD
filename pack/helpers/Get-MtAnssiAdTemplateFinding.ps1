function Get-MtAnssiAdTemplateFinding {
    <#
    .SYNOPSIS
    Turns the dangerous rights found on certificate templates into ANSSI findings.

    .DESCRIPTION
    Keeps the rights that let a principal change a template and gives each its level: 1 when the
    template is published (named in the certificateTemplates attribute of an enrollment service,
    so a CA issues certificates from it) and the right is level 1 in the control table, 2
    otherwise. AllExtendedRights is left out: on a template it grants enrollment, not control.
    Template names are compared without regard to case. Only a template where a CA looks for it
    counts as published (Test-MtAnssiAdTemplatePlace). PublishedBy names the enrollment
    services that publish the template.

    .PARAMETER Row
    The rows of Get-MtAnssiAdAceControl for the template objects.

    .PARAMETER EnrollmentService
    The enrollment service objects, with certificateTemplates in their Attribute dictionary.

    .EXAMPLE
    Get-MtAnssiAdTemplateFinding -Row $rows -EnrollmentService $services

    Returns the rows to report, with Level and Published set.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $EnrollmentService
    )

    $published = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $byName = [System.Collections.Generic.Dictionary[string, string[]]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($service in $EnrollmentService) {
        $label = ([string]$service.DistinguishedName -split '(?<!\\),', 2)[0] -replace '^CN=', ''
        foreach ($name in $service.Attribute['certificateTemplates']) {
            $null = $published.Add([string]$name)
            $key = [string]$name
            [string[]]$existing = if ($byName.ContainsKey($key)) { @($byName[$key]) } else { @() }
            $byName[$key] = @($existing + @($label) | Select-Object -Unique)
        }
    }

    foreach ($item in $Row) {
        if ($item.Control -eq 'AllExtendedRights') { continue }
        $isPublished = $published.Contains([string]$item.Name) -and
        (Test-MtAnssiAdTemplatePlace -DistinguishedName $item.DistinguishedName)
        $level = 2
        if ($isPublished -and $item.Level -eq 1) { $level = 1 }
        $publishedBy = ''
        $labels = $null
        if ($isPublished -and $byName.TryGetValue([string]$item.Name, [ref]$labels)) {
            $publishedBy = @($labels) -join '; '
        }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            Sid               = $item.Sid
            Control           = $item.Control
            Level             = $level
            IsInherited       = $item.IsInherited
            Published         = $isPublished
            PublishedBy       = $publishedBy
        }
    }
}
