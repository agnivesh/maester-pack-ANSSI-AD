# Loads Maester and puts the pack's helper functions into its module scope, where the unit tests
# mock the exported commands. Set MAESTER_PSD1 to the Maester.psd1 to test against.
if (-not $env:MAESTER_PSD1) { throw 'Set MAESTER_PSD1 to the path of Maester.psd1.' }
Import-Module $env:MAESTER_PSD1 -Force
$packHelpers = @(Get-ChildItem -LiteralPath "$PSScriptRoot/../pack/helpers" -Filter '*.ps1' | ForEach-Object FullName)
InModuleScope Maester -Parameters @{ Files = $packHelpers } {
    param($Files)
    foreach ($file in $Files) {
        $text = (Get-Content -LiteralPath $file -Raw) -replace '(?m)^(\ufeff?)function\s+', '$1function script:'
        Invoke-Expression $text
    }
}
