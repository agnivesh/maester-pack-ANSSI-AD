function Write-MtAnssiAdResourceDelegationVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-009 and returns its verdict.

    .DESCRIPTION
    Fails when Get-MtAnssiAdDcResourceDelegation found a domain controller or krbtgt account,
    with a table, and gives the number of objects whose account name was not read. Otherwise
    skips when there are such objects, since one of them could be a krbtgt account, and passes
    when there are none.

    .PARAMETER Target
    The objects returned by Get-MtAnssiAdDcResourceDelegation.

    .PARAMETER ControllerCount
    The number of domain controllers.

    .PARAMETER RowCount
    The number of objects the read returned.

    .PARAMETER ReadNote
    The sentence that says how the pack read the objects.

    .EXAMPLE
    Write-MtAnssiAdResourceDelegationVerdict -Target $targets -ControllerCount 2 -RowCount 3 `
        -ReadNote $note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Target,

        [Parameter(Mandatory)]
        [int] $ControllerCount,

        [Parameter(Mandatory)]
        [int] $RowCount,

        [Parameter(Mandatory)]
        [string] $ReadNote
    )

    $findings = @($Target | Where-Object { $_.Type })
    $unassessed = $Target.Count - $findings.Count
    $unassessedText = "$unassessed of $RowCount objects with " +
    'msDS-AllowedToActOnBehalfOfOtherIdentity could not be assessed: their account name was ' +
    'not read, so one of them could be a krbtgt account.'
    Write-Verbose "Privileged accounts with resource-based delegation: $($findings.Count)"

    if ($findings.Count -eq 0 -and $unassessed -gt 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "$unassessedText $ReadNote")
        return $null
    }
    if ($findings.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "None of the $ControllerCount domain controllers, nor a krbtgt account, allows " +
            "resource-based constrained delegation. $ReadNote")
        return $true
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable `
        -InputObject @($findings | Sort-Object -Property Type, Name) `
        -Column ([ordered]@{
            'Account'                 = { $_.Name }
            'Type'                    = { $_.Type }
            'Descriptor size (bytes)' = { $_.Size }
        })
    $note = if ($unassessed -gt 0) { " $unassessedText" } else { '' }
    Add-MtTestResultDetail -Result (
        "$($findings.Count) privileged accounts allow resource-based constrained delegation. " +
        'The accounts their descriptor allows can obtain tickets to them on behalf of any user ' +
        'and take over the domain. The test does not list the accounts the descriptor allows: ' +
        'read them with the PrincipalsAllowedToDelegateToAccount property of Get-ADComputer or ' +
        "Get-ADUser.$note $ReadNote`n`n$table")
    return $false
}
