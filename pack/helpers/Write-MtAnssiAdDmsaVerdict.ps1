function Write-MtAnssiAdDmsaVerdict {
    <#
    .SYNOPSIS
    Judges the rights read for ANSSI-AD-101 and writes the result.

    .DESCRIPTION
    Looks for the rights of Get-MtAnssiAdDmsaRule that principals outside the privileged set hold
    on the places where a dMSA can be created and on the dMSAs (Get-MtAnssiAdUntrustedRight), then
    gives them to Write-MtAnssiAdPermissionVerdict with what was not read: objects that hide their
    class, List Object mode, attributes missing from the schema. A failing result says what to
    change for each kind of right (Format-MtAnssiAdDmsaAdvice). Returns $false, $null or $true.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Schema
    The result of Read-MtAnssiAdDmsaSchema.

    .PARAMETER Read
    The result of Read-MtAnssiAdDmsaObject.

    .EXAMPLE
    Write-MtAnssiAdDmsaVerdict -State $adState -Context $context -Schema $schema -Read $read

    Writes the result and returns the verdict.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [object] $Schema,
        [Parameter(Mandatory)] [object] $Read
    )

    $guid = @{ ClassGuid = $Schema.ClassGuid; LinkGuid = $Schema.LinkGuid
        StateGuid = $Schema.StateGuid }
    $finding = @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $Read.Container `
            -Rule @(Get-MtAnssiAdDmsaRule -For Container @guid) -Level 2) +
    @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $Read.Dmsa `
            -Rule @(Get-MtAnssiAdDmsaRule -For Dmsa @guid) -Level 2)
    Write-Verbose ("Places: $($Read.Container.Count), dMSAs: $($Read.Dmsa.Count), " +
        "rights: $($finding.Count)")
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $gap = @(Format-MtAnssiAdHiddenClassGap -Count $Read.Hidden -Kind 'objects of the domain') +
    @($listObject.Gap) + @($Schema.Gap)
    $advice = Format-MtAnssiAdDmsaAdvice -Control @($finding.Control | Where-Object { $_ })
    $risk = 'Such a principal can create a dMSA, or control one, and make it the successor of ' +
    'an account, which gives the rights of that account. After the update of August 2025 ' +
    '(CVE-2025-53779) this also needs control over the account.'
    if ($advice) { $risk += "`n`nWhat to change:`n$advice`n" }
    $note = "$($Read.Note) $($Schema.Note) $($Context.ListNote) $($listObject.Note)".Trim()
    return Write-MtAnssiAdPermissionVerdict -Context $Context -Finding $finding `
        -Object (@($Read.Container) + @($Read.Dmsa)) -Gap @($gap | Where-Object { $_ }) `
        -ReadNote $note -Grade 2 -Text @{
            Scope = 'places where a dMSA can be created and dMSAs'; Risk = $risk
        }
}
