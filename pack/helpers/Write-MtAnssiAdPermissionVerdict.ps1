function Write-MtAnssiAdPermissionVerdict {
    <#
    .SYNOPSIS
    Writes the result of a check of permissions and returns its verdict.

    .DESCRIPTION
    The same rules for every check of permissions:

    - A right of an untrusted principal is a finding, and the test fails, whatever else was not
      read. A right that may be legitimate (Get-MtAnssiAdRightDoubt) is not: it is listed in a
      table of its own with the reason, and the test does not pass.
    - Without a finding, the test is skipped when a right may be legitimate, an object was not
      assessed or only in part (Problem), the caller gives a gap, or there is no object at all,
      unless AllowNone says that a domain may have none. The reason gives numbers and names.
    - It passes only otherwise. An incomplete list of privileged accounts alone does not prevent
      it: it can add a right but never hide one. A check that takes its objects or rows from the
      list must pass Context.ListGap, or a narrower gap, in Gap.

    Returns $false, $null or $true.

    .PARAMETER Context
    The result of Get-MtAnssiAdPermissionContext.

    .PARAMETER Finding
    The rows of Get-MtAnssiAdAceControl, which a caller may mark (Get-MtAnssiAdRightDoubt).

    .PARAMETER Object
    The objects of the check, with DistinguishedName and Problem.

    .PARAMETER Gap
    Other sentences about what was not read, escaped for markdown.

    .PARAMETER ReadNote
    The sentence that says how and as whom the objects were read.

    .PARAMETER Grade
    The ANSSI levels of the check, for the severity of a pass.

    .PARAMETER Text
    Scope (what the objects are, in the plural), Risk (what a finding means) and, when the
    common sentence does not fit, Pass (the sentence of a pass).

    .PARAMETER AllowNone
    The domain may have no such object: none is then not a reason to skip.

    .EXAMPLE
    Write-MtAnssiAdPermissionVerdict -Context $context -Finding $rows -Object $objects `
        -ReadNote $note -Grade 1, 2 -Text @{ Scope = 'schema objects'; Risk = '...' }

    Writes the result and returns the verdict.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object] $Context,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Finding,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Object,
        [AllowEmptyCollection()] [string[]] $Gap = @(),
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ReadNote,
        [Parameter(Mandatory)] [int[]] $Grade,
        [Parameter(Mandatory)] [hashtable] $Text,
        [switch] $AllowNone
    )

    $certain = [System.Collections.Generic.List[object]]::new()
    $possible = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $Finding) {
        $why = Get-MtAnssiAdRightDoubt -Context $Context -Row $row
        if ($why) { $possible.Add([pscustomobject]@{ Entry = $row; Why = $why }) }
        else { $certain.Add($row) }
    }
    $open = Get-MtAnssiAdVerdictGap -Possible $possible.Count -Object $Object -Gap $Gap `
        -Scope $Text.Scope -AllowNone:$AllowNone
    $tail = Join-MtAnssiAdNote -Evidence $Context.Evidence -Note @(
        $open; $Context.BroadNote; $Context.RootLookupNote; $ReadNote; $Context.Privileged.ReadNote)
    $list = ''
    if ($possible.Count -gt 0) {
        $list = "`n`n" + (Format-MtAnssiAdPossibleRight -Row $possible `
                -Principal $Context.Principal)
    }

    if ($certain.Count -gt 0) {
        $table = Format-MtAnssiAdAceControlTable -Row $certain -Principal $Context.Principal
        Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade @($certain.Level)) -Result (
            "$($certain.Count) dangerous rights on $($Text.Scope) are held by principals outside " +
            "the privileged set. $($Text.Risk) $tail`n`n$table$list")
        return $false
    }
    if ($open) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$tail$list"
        return $null
    }
    $common = 'No principal outside the privileged set holds a dangerous right on the ' +
    "$($Object.Count) $($Text.Scope)."
    $pass = @($Text.Pass, $common).Where({ $_ }, 'First')[0]
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade $Grade) -Result "$pass $tail"
    return $true
}
