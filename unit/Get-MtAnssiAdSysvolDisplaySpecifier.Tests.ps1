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
        @{ Menu = '1,&A,\\dc1\SYSVOL backup\a.vbs' }
        @{ Menu = '1,{62AE1F9A-126A-11D0-A14B-0800361B1103}' }
        @{ Menu = '1,&A,C:\tools\sysvol.cmd' }
    ) {
        Get-Entry -Admin $Menu | Should -BeNullOrEmpty
    }

    It 'marks as unclear a command with a SYSVOL path and a path on another share' {
        $found = Get-Entry -Admin '1,&A,cmd /c \\dc1\SYSVOL\a.cmd & \\fs1\tools\b.cmd'

        $found.Count | Should -Be 1
        $found[0].Location | Should -Be 'Unclear'
    }

    It 'leaves out a command with two paths on other shares' {
        Get-Entry -Admin '1,&A,\\fs1\tools\a.cmd \\fs2\tools\b.cmd' | Should -BeNullOrEmpty
    }
}
