function Read-MtAnssiAdTemplatePermission {
    <#
    .SYNOPSIS
    Reads the certificate templates with their permissions and the CAs that publish them.

    .DESCRIPTION
    Reads every object below CN=Public Key Services in the Configuration partition
    (Read-MtAnssiAdPermission) and returns Object (the templates, those that hide their class
    included), EnrollmentService, Gap, Reason and Note. Gap names the templates that a CA
    publishes and that were not found, escaped for markdown: they were deleted or are hidden.
    When the container itself was not found, Object holds it with its Problem.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER ConfigurationDn
    The distinguished name of the Configuration partition.

    .EXAMPLE
    Read-MtAnssiAdTemplatePermission -State $adState -ConfigurationDn $configuration

    Returns the templates in Object.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $ConfigurationDn
    )

    $pks = "CN=Public Key Services,CN=Services,$ConfigurationDn"
    $read = Read-MtAnssiAdPermission -State $State -SearchBase $pks `
        -Subject 'The permissions of the certificate templates' -Attribute 'certificateTemplates'
    $result = [pscustomobject]@{
        Object = @(); EnrollmentService = @(); Reason = $read.Reason; Note = $read.Note
        Gap    = @($read.Gap | Where-Object { $_ })
    }
    $result.Object = @($read.Object | Where-Object { $_.DistinguishedName -eq $pks -and
            $_.Problem -and $null -eq $_.Attribute })
    if ($result.Reason -or $result.Object.Count -gt 0) { return $result }

    $result.Object = @(Select-MtAnssiAdObjectOfClass -Object $read.Object `
            -Class 'pKICertificateTemplate' -Below "CN=Certificate Templates,$pks")
    $result.EnrollmentService = @(Select-MtAnssiAdObjectOfClass -Object $read.Object `
            -Class 'pKIEnrollmentService' -Below "CN=Enrollment Services,$pks")
    $missing = @(Get-MtAnssiAdMissingTemplate -Template $result.Object `
            -EnrollmentService $result.EnrollmentService)
    if ($missing.Count -gt 0) {
        $shown = foreach ($item in ($missing | Select-Object -First 5)) {
            Get-MtSafeMarkdown $item.Name
        }
        $result.Gap += "$($missing.Count) templates that a CA publishes were not found: " +
        "$($shown -join ', ')."
    }
    return $result
}
