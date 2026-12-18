BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Entry {
        param([string[]] $Admin = @(), [string[]] $Shell = @())
        $attribute = @{ name = @('user-Display') }
        if ($Admin) { $attribute['adminContextMenu'] = $Admin }
        if ($Shell) { $attribute['shellContextMenu'] = $Shell }
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=user-Display,CN=409,CN=DisplaySpecifiers,CN=Configuration,DC=x'
            Attribute         = $attribute
        }
        InModuleScope Maester -Parameters @{ Row = $row } {
            param($Row)
            @(Get-MtAnssiAdSysvolDisplaySpecifier -DisplaySpecifier $Row)
        }
    }
}

Describe 'Get-MtAnssiAdSysvolDisplaySpecifier' {
    It 'returns an entry on <Share> of <Server>, whoever the server is' -ForEach @(
        @{ Server = 'dc1.contoso.com'; Share = 'SYSVOL' }
        @{ Server = 'other.example'; Share = 'SYSVOL' }
        @{ Server = 'DC9'; Share = 'netlogon' }
    ) {
        $found = Get-Entry -Admin "1,&A,\\$Server\$Share\a.cmd"

        $found.Count | Should -Be 1
        $found[0].Location | Should -Be 'SYSVOL'
        $found[0].Attribute | Should -Be 'adminContextMenu'
        $found[0].Specifier | Should -Be 'user-Display (409)'
    }

    It 'reads the shell menu, interpreters, quotes and long UNC paths' -ForEach @(
        @{ Menu = '1,&A,wscript.exe "\\dc1\SYSVOL\a.vbs"' }
        @{ Menu = '1,&A,//dc1/NETLOGON/a.cmd' }
        @{ Menu = '1,&A,\\?\UNC\dc1\SYSVOL\a.cmd' }
    ) {
        $found = Get-Entry -Shell $Menu

        $found.Count | Should -Be 1
        $found[0].Attribute | Should -Be 'shellContextMenu'
        $found[0].Location | Should -Be 'SYSVOL'
    }

    It 'leaves out a program on another share, a class ID and a local program' -ForEach @(
        @{ Menu = '1,&A,\\fs1\tools\a.vbs' }
        @{ Menu = '1,&A,\\fs1\tools\netlogon.vbs' }
        @{ Menu = '1,{62AE1F9A-126A-11D0-A14B-0800361B1103}' }
        @{ Menu = '1,&A,C:\tools\sysvol.cmd' }
    ) {
        Get-Entry -Admin $Menu | Should -BeNullOrEmpty
    }

    It 'finds the SYSVOL path of a command with a path on another share, in either order' `
        -ForEach @(
        @{ Menu = 'cmd /c \\dc1\SYSVOL\a.cmd & \\fs1\tools\b.cmd' }
        @{ Menu = 'cmd /c \\fs1\tools\b.cmd & \\dc1\NETLOGON\a.cmd' }
    ) {
        $found = Get-Entry -Admin "1,&A,$Menu"

        $found.Count | Should -Be 1
        $found[0].Location | Should -Be 'SYSVOL'
    }

    It 'leaves out a command whose paths are all on other shares, whatever the file names' `
        -ForEach @(
        @{ Menu = '\\fs1\tools\a.cmd \\fs1\scripts\netlogon.vbs' }
        @{ Menu = '\\fs1\x\a.cmd \\fs2\sysvol-copy\b.cmd' }
    ) {
        Get-Entry -Admin "1,&A,$Menu" | Should -BeNullOrEmpty
    }

    It 'marks as unclear a share that starts with SYSVOL and a space, which may take arguments' {
        $found = Get-Entry -Admin '1,&A,\\dc1\SYSVOL backup\a.vbs'

        $found.Count | Should -Be 1
        $found[0].Location | Should -Be 'Unclear'
    }

    It 'marks as unclear a share that is followed by & without a space: <Menu>' -ForEach @(
        @{ Menu = 'cmd.exe /c pushd \\dc1\NETLOGON&&run.cmd' }
        @{ Menu = 'cmd.exe /c pushd \\dc1\SYSVOL&run.cmd' }
    ) {
        $found = Get-Entry -Admin "1,&A,$Menu"

        $found.Count | Should -Be 1
        $found[0].Location | Should -Be 'Unclear'
    }

    It 'gives SYSVOL, not unclear, when one path is clear and another is not' {
        $found = Get-Entry -Admin '1,&A,\\dc1\SYSVOL x\a.vbs \\dc1\SYSVOL\b.vbs'

        $found[0].Location | Should -Be 'SYSVOL'
    }

    It 'leaves out a command with two paths on other shares' {
        Get-Entry -Admin '1,&A,\\fs1\tools\a.cmd \\fs2\tools\b.cmd' | Should -BeNullOrEmpty
    }
}
