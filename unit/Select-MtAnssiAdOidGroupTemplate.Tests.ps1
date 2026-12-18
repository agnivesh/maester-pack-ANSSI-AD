BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Select-Linked {
        param([string[]] $Usage = @(), [string[]] $Policy = @('1.2'))
        $item = [PSCustomObject]@{
            DistinguishedName = 'CN=T'; Name = 'T'; Problem = $null; Usage = $Usage
            NameFlag = 0; IsNameFlagRead = $true; ApprovalRequired = $false; Policy = $Policy
        }
        InModuleScope Maester -Parameters @{ Item = $item } {
            param($Item)
            $link = @{ '1.2' = [string[]]@('CN=G1'); '3.4' = [string[]]@('CN=G2', 'CN=G1') }
            @(Select-MtAnssiAdOidGroupTemplate -TemplateProfile @($Item) -Link $link)
        }
    }
}

Describe 'Select-MtAnssiAdOidGroupTemplate' {
    It 'keeps a template with a linked policy and a usage <Name>' -ForEach @(
        @{ Name = 'for logon'; Usage = @('1.3.6.1.5.5.7.3.2') }
        @{ Name = 'for smart card logon'; Usage = @('1.3.6.1.4.1.311.20.2.2') }
        @{ Name = 'for PKINIT'; Usage = @('1.3.6.1.5.2.3.4') }
        @{ Name = 'for any purpose'; Usage = @('2.5.29.37.0') }
        @{ Name = 'for any application policy'; Usage = @('1.3.6.1.4.1.311.10.12.1') }
        @{ Name = 'that is empty'; Usage = @() }
    ) {
        $result = Select-Linked -Usage $Usage

        $result.Count | Should -Be 1
        $result[0].GroupDn | Should -Be @('CN=G1')
        $result[0].Unread | Should -BeFalse
    }

    It 'leaves out a template that cannot be used to log on' {
        (Select-Linked -Usage @('1.3.6.1.5.5.7.3.1')).Count | Should -Be 0
    }

    It 'leaves out a template without a linked policy' {
        (Select-Linked -Policy @('9.9')).Count | Should -Be 0
        (Select-Linked -Policy @()).Count | Should -Be 0
    }

    It 'names each group once when several policies are linked' {
        (Select-Linked -Policy @('1.2', '3.4'))[0].GroupDn | Should -Be @('CN=G1', 'CN=G2')
    }
}
