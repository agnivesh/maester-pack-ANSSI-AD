function Get-MtAnssiAdDmsaSeverity {
    <#
    .SYNOPSIS
    Chooses the level of ANSSI-AD-101 from the operating systems of the domain controllers.

    .DESCRIPTION
    Returns Level (2, which is High, or 3, which is Medium) and Text, the sentence for the result.
    A dMSA can be used only by a domain controller with Windows Server 2025. The level is High
    when one runs it, when the operating system of one was not read, or when the controllers were
    not returned or none was found; it is Medium when all were read and none runs it, since the
    right cannot be used yet.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers categories.

    .EXAMPLE
    Get-MtAnssiAdDmsaSeverity -State $adState

    Returns 2 and the sentence when a controller runs Windows Server 2025.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $State
    )

    $level = 2
    if ($null -eq $State.Computers -or $null -eq $State.DomainControllers) {
        $text = 'The domain controllers were not returned, so it is not known whether one ' +
        'runs Windows Server 2025.'
        return [pscustomobject]@{ Level = $level; Text = $text }
    }
    $controller = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers)
    $system = @($controller | ForEach-Object { [string]$_.Computer.OperatingSystem })
    $new = @($system | Where-Object { $_ -like '*2025*' }).Count
    $unread = @($system | Where-Object { -not $_ }).Count
    $total = $controller.Count
    if ($total -eq 0) {
        $text = 'No domain controller was found, so it is not known whether one runs ' +
        'Windows Server 2025.'
    } elseif ($new -gt 0) {
        $text = "$new of $total domain controllers run Windows Server 2025."
    } elseif ($unread -gt 0) {
        $text = "The operating system of $unread of $total domain controllers was not read, " +
        'so one may run Windows Server 2025.'
    } else {
        $level = 3
        $text = "No domain controller runs Windows Server 2025 ($total read), so a dMSA " +
        'cannot be used yet; this changes when the first one joins.'
    }
    return [pscustomobject]@{ Level = $level; Text = $text }
}
