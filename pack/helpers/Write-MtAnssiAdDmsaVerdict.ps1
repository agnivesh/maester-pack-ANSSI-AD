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
    $severity = Get-MtAnssiAdDmsaSeverity -State $State -DomainDn $Context.NamingContext.Domain
    $level = $severity.Level
    $containerRule = @(Get-MtAnssiAdDmsaRule -For Container -Parent $Schema.Parent @guid)
    $found = @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $Read.Container `
            -Rule $containerRule -Level $level) +
    @(Get-MtAnssiAdUntrustedRight -Context $Context -Object $Read.Dmsa `
            -Rule @(Get-MtAnssiAdDmsaRule -For Dmsa @guid) -Level $level)
    $finding = @(Merge-MtAnssiAdInheritedRight -Row $found)
    Write-Verbose ("Places: $($Read.Container.Count), dMSAs: $($Read.Dmsa.Count), " +
        "rights: $($found.Count), shown: $($finding.Count)")
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $gap = @(Format-MtAnssiAdHiddenClassGap -Count $Read.Hidden -Kind 'objects of the domain') +
    @($listObject.Gap) + @($Schema.Gap)
    $advice = Format-MtAnssiAdDmsaAdvice -Control @($finding.Control | Where-Object { $_ })
    $risk = 'A principal with such a right can create a dMSA, or change one, and set the ' +
    'account it succeeds, so that the dMSA gets the rights of that account. This works on a ' +
    'Windows Server 2025 domain controller without the update of August 2025 ' +
    '(CVE-2025-53779); with it, control over the account is needed too.'
    if ($advice) { $risk += "`n`nWhat to change:`n$advice`n" }
    $note = ("$($severity.Text) $($Read.Note) $($Schema.Note) $($Context.ListNote) " +
        $listObject.Note).Trim()
    return Write-MtAnssiAdPermissionVerdict -Context $Context -Finding $finding `
        -Object (@($Read.Container) + @($Read.Dmsa)) -Gap @($gap | Where-Object { $_ }) `
        -ReadNote $note -Grade $level -Text @{
            Scope = 'places where a dMSA can be created and dMSAs'; Risk = $risk
        }
}
