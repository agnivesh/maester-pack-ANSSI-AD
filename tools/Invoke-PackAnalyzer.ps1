#Requires -Version 7.4
<#
.SYNOPSIS
Runs PSScriptAnalyzer on the pack, its unit tests and this tool, and fails on any finding.

.DESCRIPTION
The pre-commit hook (.pre-commit-config.yaml) and CI (.github/workflows/psscriptanalyzer.yml) both
run this script, so they apply the same rules: every default rule of PSScriptAnalyzer 1.25.0, at
every severity.

Under WSL, the Windows folders in PATH (/mnt/...) are left out for this process. The analyzer
searches PATH for every command name it cannot resolve, and those folders make that take about a
minute per file.

.PARAMETER Path
The files or folders to analyze. Defaults to the pack, unit and tools folders.

.EXAMPLE
./tools/Invoke-PackAnalyzer.ps1

Analyzes every PowerShell file in the pack, its unit tests and this tool.

.EXAMPLE
./tools/Invoke-PackAnalyzer.ps1 pack/helpers/Get-MtAnssiAdServer.ps1 `
    pack/tests/Test.MP.ANSSI.059.ps1

Analyzes the two files, as the pre-commit hook does with the staged files.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]] $Path = @('pack', 'unit', 'tools' | ForEach-Object {
            Join-Path -Path (Split-Path -Path $PSScriptRoot) -ChildPath $_
        })
)

$ErrorActionPreference = 'Stop'
$version = '1.25.0'

if ($env:WSL_DISTRO_NAME) {
    $separator = [System.IO.Path]::PathSeparator
    $kept = $env:PATH -split $separator | Where-Object { $_ -notlike '/mnt/*' }
    $env:PATH = $kept -join $separator
}

if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer | Where-Object Version -EQ $version)) {
    throw "PSScriptAnalyzer $version is not installed. Install it with: " +
        "Install-Module -Name PSScriptAnalyzer -RequiredVersion $version -Scope CurrentUser"
}
Import-Module -Name PSScriptAnalyzer -RequiredVersion $version

$findings = @(foreach ($item in $Path) { Invoke-ScriptAnalyzer -Path $item -Recurse })
if ($findings.Count -gt 0) {
    foreach ($finding in $findings) {
        $file = [System.IO.Path]::GetRelativePath($PWD.Path, $finding.ScriptPath)
        "${file}:$($finding.Line): [$($finding.Severity)] $($finding.RuleName): $($finding.Message)"
    }
    throw "PSScriptAnalyzer $version reported $($findings.Count) finding(s). " +
        'Fix them, or suppress one with a justification.'
}
"PSScriptAnalyzer ${version}: no findings in $($Path.Count) path(s)."
