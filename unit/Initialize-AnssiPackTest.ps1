# Loads Maester and puts the pack's helper functions into its module scope, where the unit tests
# mock the exported commands. Set MAESTER_PSD1 to the Maester.psd1 to test against.
if (-not $env:MAESTER_PSD1) { throw 'Set MAESTER_PSD1 to the path of Maester.psd1.' }
Import-Module $env:MAESTER_PSD1 -Force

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
