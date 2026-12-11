# Loads Maester and puts the pack's helper functions into its module scope, where the unit tests
# mock the exported commands. Set MAESTER_PSD1 to the Maester.psd1 to test against.
if (-not $env:MAESTER_PSD1) { throw 'Set MAESTER_PSD1 to the path of Maester.psd1.' }
# Import Maester once per process: importing a module of this size again for every test file
# makes the memory of a Pester run grow with each file.
$maesterBase = Split-Path -Path (Resolve-Path -LiteralPath $env:MAESTER_PSD1).Path
if (-not (Get-Module -Name Maester | Where-Object ModuleBase -EQ $maesterBase)) {
    Import-Module $env:MAESTER_PSD1 -Force
}

# Dot-sources a pack file into Maester's module scope: its functions see Maester's internal
# commands, and the mocks of a test apply to them, as when the pack is installed.
function Import-AnssiPackFile {
    param([Parameter(Mandatory)] [string] $Path)
    . (Get-Module -Name Maester) { param($File) . $File } $Path
}

$helperFolder = Join-Path -Path (Split-Path -Path $PSScriptRoot) -ChildPath 'pack/helpers'
foreach ($helper in Get-ChildItem -LiteralPath $helperFolder -Filter '*.ps1') {
    Import-AnssiPackFile -Path $helper.FullName
}
