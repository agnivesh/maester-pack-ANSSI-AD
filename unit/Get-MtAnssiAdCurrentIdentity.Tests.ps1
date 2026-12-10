BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Get-MtAnssiAdCurrentIdentity' {
    It 'names the Windows account on Windows' -Skip:(-not $IsWindows) {
        $expected = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

        InModuleScope Maester { Get-MtAnssiAdCurrentIdentity } | Should -Be $expected
    }

    It 'names the local user, the system and its Kerberos ticket elsewhere' -Skip:$IsWindows {
        $identity = InModuleScope Maester { Get-MtAnssiAdCurrentIdentity }
        $system = if ($IsMacOS) { 'macOS' } else { 'Linux' }

        $expected = "local user $([Environment]::UserName) on $system (its default Kerberos ticket)"
        $identity | Should -Be $expected
    }
}
