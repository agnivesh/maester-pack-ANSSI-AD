BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-UncLocation {
        param([string] $Command)
        InModuleScope Maester -Parameters @{ Command = $Command } {
            param($Command)
            Get-MtAnssiAdUncLocation -Command $Command
        }
    }
}

Describe 'Get-MtAnssiAdUncLocation' {
    It 'finds a file server share in <Command>' -ForEach @(
        @{ Command = '\\fs1\tools\run.vbs' }
        @{ Command = '"\\fs1\tools\run me.vbs" /q' }
        @{ Command = 'C:\Windows\System32\wscript.exe \\fs1\tools\reset.vbs' }
        @{ Command = 'cmd /c \\fs\s\x.bat' }
        @{ Command = 'powershell -File \\fs\s\x.ps1' }
        @{ Command = 'powershell -File "\\fs\s\x.ps1"' }
        @{ Command = '//fs/share/x.vbs' }
        @{ Command = 'wscript \\contoso.com\SYSVOL\a.vbs \\fs1\x\b.vbs' }
        @{ Command = '\\fs1\SYSVOL2\a.cmd' }
    ) {
        Get-UncLocation -Command $Command | Should -BeExactly 'File server'
    }

    It 'finds a SYSVOL or NETLOGON share in <Command>' -ForEach @(
        @{ Command = '\\contoso.com\SYSVOL\a.cmd' }
        @{ Command = 'wscript.exe //contoso.com/netlogon/a.vbs' }
    ) {
        Get-UncLocation -Command $Command | Should -BeExactly 'SYSVOL'
    }

    It 'finds no share in <Command>' -ForEach @(
        @{ Command = 'C:\Windows\notepad.exe' }
        @{ Command = '{12345678-1234-1234-1234-123456789012}' }
        @{ Command = 'https://intranet.contoso.com/tools/run.hta' }
        @{ Command = '\\?\C:\Tools\run.exe' }
        @{ Command = '\\.\pipe\tools' }
        @{ Command = '\\fs1' }
        @{ Command = '' }
    ) {
        Get-UncLocation -Command $Command | Should -BeNullOrEmpty
    }
}
