function Write-MtAnssiAdDeniedGroupVerdict {
    <#
    .SYNOPSIS
    Writes the result of ANSSI-AD-068 and returns its verdict.

    .DESCRIPTION
    Passes when no default member is missing and those of the forest root domain were checked.
    Fails, with a table of the members not found, when at least one is missing for certain.
    Otherwise skips: each of them may be a member that was not read.

    .PARAMETER Fact
    The result of Get-MtAnssiAdDeniedGroupFact.

    .PARAMETER RootGap
    The sentence that says why Schema Admins and Enterprise Admins were not checked, or empty.

    .PARAMETER ReadNote
    The sentences that say how the group was read and what is missing.

    .PARAMETER IsPartial
    The group does not list every member to the identity, so any of them may be hidden.

    .EXAMPLE
    Write-MtAnssiAdDeniedGroupVerdict -Fact $fact -RootGap $scope.Gap -ReadNote $read.Note

    Returns $true, $false or $null, after it adds the result detail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Fact,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $RootGap,
        [Parameter(Mandatory)] [string] $ReadNote,
        [switch] $IsPartial
    )

    $missing = @($Fact.Missing)
    $note = "$RootGap$ReadNote"
    Write-Verbose "Missing default members: $($missing.Count), certain: $($Fact.CertainCount)"

    if ($missing.Count -eq 0 -and $RootGap) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "The group holds the default members of the domain. $note")
        return $null
    }
    if ($missing.Count -eq 0) {
        Add-MtTestResultDetail -Result (
            "The Denied RODC Password Replication Group holds all the default members. $note")
        return $true
    }
    $names = Get-MtSafeMarkdown (@($missing.Name) -join ', ')
    if ($Fact.CertainCount -eq 0 -or $IsPartial) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason (
            "These default members were not found among the members read: $names. They may be " +
            "among the members that could not be read. $note")
        return $null
    }

    $table = ConvertTo-MtAnssiAdMarkdownTable -InputObject $missing -Column ([ordered]@{
            'Default member not found' = { $_.Name }
            'SID'                      = { $_.Sid }
        })
    $gap = "$($missing.Count) default members."
    if ($Fact.CertainCount -lt $missing.Count) {
        $gap = "default members, at least $($Fact.CertainCount); the members " +
        'listed may include members whose SID could not be read.'
    }
    Add-MtTestResultDetail -Result (
        "The Denied RODC Password Replication Group is missing $gap Read-only domain " +
        "controllers may cache their passwords. $note`n`n$table")
    return $false
}
