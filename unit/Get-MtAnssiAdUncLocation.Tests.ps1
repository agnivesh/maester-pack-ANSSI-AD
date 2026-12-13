BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-UncLocation {
        param(
            [string] $Command,
            [string[]] $Trusted = @('contoso.com', 'CONTOSO', 'dc1.contoso.com', 'DC1')
        )
        InModuleScope Maester -Parameters @{ Command = $Command; Trusted = $Trusted } {
            param($Command, $Trusted)
            Get-MtAnssiAdUncLocation -Command $Command -TrustedServer $Trusted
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
        @{ Command = '\\evil\SYSVOL\contoso.com\scripts\a.vbs' }
        @{ Command = '\\evil.contoso.com\NETLOGON\a.vbs' }
        @{ Command = '\\contoso.com.evil.net\SYSVOL\a.vbs' }
        @{ Command = 'file://evil/share/x.exe' }
        @{ Command = 'FILE://evil/share/x.exe' }
        @{ Command = 'file:\\evil\share\x.exe' }
        @{ Command = 'file:///\\evil\share\x.exe' }
        @{ Command = '\\?\UNC\evil\share\x.vbs' }
        @{ Command = '\\.\unc\evil\share\x.vbs' }
        @{ Command = 'file://evil/SYSVOL/x.vbs' }
        @{ Command = '\\?\UNC\evil\NETLOGON\x.vbs' }
        @{ Command = 'ftp://evil/share/x.exe' }
        @{ Command = 'wscript.exe "\\dc1\SYSVOL backup\run.vbs"' }
        @{ Command = '"\\contoso.com\NETLOGON old\a.cmd" /q' }
        @{ Command = '"\\dc1\SYSVOL \a.vbs"' }
        @{ Command = 'wscript.exe \\dc1\SYSVOL backup\run.vbs' }
        @{ Command = 'wscript.exe //dc1/netlogon old/a.vbs' }
        @{ Command = "\\dc1\SYSVOL'x\a.vbs" }
        @{ Command = '\\dc1\SYSVOL;x\a.vbs' }
        @{ Command = '\\dc1\SYSVOL tools\run.cmd' }
        @{ Command = '"\\dc1\SYSVOL /x"' }
        @{ Command = '"file://dc1/SYSVOL /x"' }
        @{ Command = 'cmd /c "\\dc1\NETLOGON && run.cmd"' }
        @{ Command = '\\dc1\SYSVOL & tools\run.cmd' }
        @{ Command = ' file://dc1/SYSVOL & tools/run.vbs' }
        @{ Command = 'wscript.exe \\dc1\SYSVOL&tools\run.vbs' }
        @{ Command = 'cmd.exe /c pushd \\dc1\NETLOGON && \\fs1\tools\run.cmd' }
        @{ Command = 'cmd.exe /c pushd \\evil\NETLOGON && run.cmd' }
        @{ Command = "\\o'brien\tools\run.cmd" }
        @{ Command = "powershell -Command & '\\fs1\tools\run.ps1'" }
        @{ Command = "explorer.exe '\\dc1\NETLOGON'" }
    ) {
        Get-UncLocation -Command $Command | Should -BeExactly 'File server'
    }

    It 'finds a SYSVOL or NETLOGON share of the domain in <Command>' -ForEach @(
        @{ Command = '\\contoso.com\SYSVOL\a.cmd' }
        @{ Command = 'wscript.exe //CONTOSO.COM/netlogon/a.vbs' }
        @{ Command = '\\contoso\NETLOGON\a.cmd' }
        @{ Command = '\\dc1\SYSVOL\a.cmd' }
        @{ Command = '\\dc1.contoso.com.\SYSVOL\a.cmd' }
        @{ Command = 'file://contoso.com/SYSVOL/a.vbs' }
        @{ Command = 'file:\\DC1\sysvol\a.cmd' }
        @{ Command = 'file:///\\dc1\NETLOGON\a.cmd' }
        @{ Command = '\\?\UNC\dc1\NETLOGON\a.cmd' }
        @{ Command = '\\.\UNC\contoso.com\SYSVOL\a.cmd' }
        @{ Command = 'wscript.exe "\\dc1\SYSVOL\contoso.com\scripts\run me.vbs" /b' }
        @{ Command = 'explorer.exe "\\dc1\NETLOGON"' }
        @{ Command = 'cmd.exe /c pushd \\dc1\NETLOGON && run.cmd' }
        @{ Command = 'cmd.exe /c "pushd \\dc1\NETLOGON && run.cmd"' }
        @{ Command = 'cmd.exe /c pushd \\dc1\NETLOGON & run.cmd' }
        @{ Command = 'cmd.exe /c dir \\dc1\SYSVOL | more' }
        @{ Command = 'cmd.exe /c dir \\dc1\SYSVOL > C:\list.txt' }
        @{ Command = 'powershell -Command cd \\dc1\NETLOGON ; .\run.ps1' }
        @{ Command = 'explorer.exe \\dc1\NETLOGON , x' }
        @{ Command = 'robocopy.exe \\dc1\NETLOGON "C:\My scripts"' }
        @{ Command = '\\dc1\NETLOGON /x' }
        @{ Command = '\\dc1\NETLOGON ' }
        @{ Command = "powershell -Command & '\\dc1\NETLOGON\run.ps1'" }
        @{ Command = 'wscript.exe \\dc1\SYSVOL\reset.vbs /q' }
    ) {
        Get-UncLocation -Command $Command | Should -BeExactly 'SYSVOL'
    }

    It 'trusts no SYSVOL share when no server is known' {
        Get-UncLocation -Command '\\contoso.com\SYSVOL\a.cmd' -Trusted @() |
            Should -BeExactly 'File server'
    }

    It 'finds no share in <Command>' -ForEach @(
        @{ Command = 'C:\Windows\notepad.exe' }
        @{ Command = '{12345678-1234-1234-1234-123456789012}' }
        @{ Command = 'https://intranet.contoso.com/tools/run.hta' }
        @{ Command = 'HTTP://intranet/tools/run.hta' }
        @{ Command = 'file:///C:/Tools/run.exe' }
        @{ Command = 'file:C:\Tools\run.exe' }
        @{ Command = '\\?\C:\Tools\run.exe' }
        @{ Command = '\\.\pipe\tools' }
        @{ Command = '\\fs1' }
        @{ Command = '' }
    ) {
        Get-UncLocation -Command $Command | Should -BeNullOrEmpty
    }
}
